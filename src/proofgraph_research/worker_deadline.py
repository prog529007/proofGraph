"""Immutable, envelope-bound campaign timing for research workers."""

from __future__ import annotations

import json
from collections.abc import Mapping

from proofgraph.canonical import canonical_json_bytes


CAMPAIGN_DEADLINE_MARKER = "PROOFGRAPH_CAMPAIGN_DEADLINE_V1 "
CAMPAIGN_DEADLINE_PROFILE = "proofgraph.campaign-deadline/1"
SYNTHESIS_INPUT_PROFILE = "proofgraph.deadline-synthesis-input/1"
DEADLINE_PLAN_FIELDS = (
    "research_cutoff_unix_ms",
    "handoff_cutoff_unix_ms",
    "accumulation_cutoff_unix_ms",
    "synthesis_cutoff_unix_ms",
    "deadline_unix_ms",
)


def validate_deadline_plan(value: Mapping[str, int]) -> dict[str, int]:
    if not isinstance(value, Mapping) or set(value) != set(DEADLINE_PLAN_FIELDS):
        raise ValueError("campaign deadline plan has invalid fields")
    values = [value[name] for name in DEADLINE_PLAN_FIELDS]
    if any(type(item) is not int or not 0 < item <= 253402300799000 for item in values):
        raise ValueError("campaign deadlines must be positive Unix milliseconds")
    if values != sorted(values):
        raise ValueError("campaign deadlines must be ordered")
    return {name: value[name] for name in DEADLINE_PLAN_FIELDS}


def validate_worker_deadline(value: object) -> dict[str, object]:
    if type(value) is not dict or set(value) != {
        *DEADLINE_PLAN_FIELDS, "profile", "role", "execution_cutoff_unix_ms",
    }:
        raise ValueError("worker campaign deadline has invalid fields")
    plan = validate_deadline_plan({name: value[name] for name in DEADLINE_PLAN_FIELDS})
    if value["profile"] != CAMPAIGN_DEADLINE_PROFILE:
        raise ValueError("worker campaign deadline has invalid profile")
    role = value["role"]
    if role not in ("research", "accumulator", "synthesis"):
        raise ValueError("worker campaign deadline has invalid role")
    expected = plan[{
        "research": "handoff_cutoff_unix_ms",
        "accumulator": "accumulation_cutoff_unix_ms",
        "synthesis": "synthesis_cutoff_unix_ms",
    }[role]]
    if type(value["execution_cutoff_unix_ms"]) is not int or value["execution_cutoff_unix_ms"] != expected:
        raise ValueError("worker execution cutoff differs from its campaign role")
    return dict(value)


def deadline_instruction(value: object) -> str:
    descriptor = validate_worker_deadline(value)
    return "\n" + CAMPAIGN_DEADLINE_MARKER + canonical_json_bytes(descriptor).decode("utf-8") + "\n"


def parse_deadline_instruction(instruction: str) -> dict[str, object] | None:
    matches = [line[len(CAMPAIGN_DEADLINE_MARKER):] for line in instruction.splitlines()
               if line.startswith(CAMPAIGN_DEADLINE_MARKER)]
    if not matches:
        return None
    if len(matches) != 1:
        raise ValueError("worker instruction contains multiple campaign deadlines")
    if len(matches[0]) > 4096:
        raise ValueError("worker campaign deadline descriptor is oversized")
    return validate_worker_deadline(json.loads(matches[0]))
