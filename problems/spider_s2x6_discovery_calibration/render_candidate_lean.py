#!/usr/bin/env python3
"""Render a candidate-specific, self-contained Lean proof from exact bytes."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sys
from typing import Any


INSTANCE_DIGEST = "sha256:f360cf9e02804810febdc2c091a3c472fa0163b0198ba938fc8f1e500fd05423"
GRAPH_DIGEST = "sha256:eba64b28130eddbb3c0eb6e463f9e6d114254bca685207932867312d3171b23c"
FIELDS = {"graph_payload_digest", "instance_payload_digest", "schema_version", "vertex_labels"}
MAX_PAYLOAD_BYTES = 4096


class RenderFailure(ValueError):
    pass


def canonical(value: object) -> bytes:
    return json.dumps(value, allow_nan=False, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")


def digest(payload: bytes) -> str:
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def candidate(payload: bytes) -> tuple[int, ...]:
    if type(payload) is not bytes or not 0 < len(payload) <= MAX_PAYLOAD_BYTES:
        raise RenderFailure("candidate exceeds its exact byte cap")
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise RenderFailure("candidate repeats a key")
            result[key] = value
        return result
    try:
        value = json.loads(payload.decode("utf-8", errors="strict"), object_pairs_hook=pairs,
            parse_constant=lambda token: (_ for _ in ()).throw(RenderFailure(f"unsupported number {token}")))
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise RenderFailure("candidate is not strict JSON") from exc
    if type(value) is not dict or set(value) != FIELDS or canonical(value) != payload:
        raise RenderFailure("candidate is not one exact canonical object")
    if (type(value["schema_version"]) is not int or value["schema_version"] != 1
        or value["instance_payload_digest"] != INSTANCE_DIGEST
        or value["graph_payload_digest"] != GRAPH_DIGEST):
        raise RenderFailure("candidate is outside the exact S(2^6) scope")
    labels = value["vertex_labels"]
    if type(labels) is not list or len(labels) != 13 or any(type(item) is not int for item in labels):
        raise RenderFailure("candidate labels must be thirteen exact integers")
    return tuple(labels)


def render(payload: bytes) -> bytes:
    labels = candidate(payload)
    label_text = ", ".join(str(item) for item in labels)
    payload_digest = digest(payload)
    source = f'''import Std

namespace ProofGraphSpiderS2X6DiscoveryCalibration

def natAt : List Nat → Nat → Nat
  | [], _ => 0
  | head :: _, 0 => head
  | _ :: tail, Nat.succ index => natAt tail index

def absDiff (a b : Nat) : Nat := (a - b) + (b - a)

def edges : List (Nat × Nat) :=
  [(0,1),(0,3),(0,5),(0,7),(0,9),(0,11),
   (1,2),(3,4),(5,6),(7,8),(9,10),(11,12)]

def edgeDifferences (labels : List Nat) : List Nat :=
  edges.map fun edge => absDiff (natAt labels edge.1) (natAt labels edge.2)

def natEqual : Nat → Nat → Bool
  | 0, 0 => true
  | 0, Nat.succ _ => false
  | Nat.succ _, 0 => false
  | Nat.succ left, Nat.succ right => natEqual left right

def contains (value : Nat) : List Nat → Bool
  | [] => false
  | head :: tail => natEqual value head || contains value tail

def checkDistinct : List Nat → Bool
  | [] => true
  | head :: tail => !contains head tail && checkDistinct tail

def allRange (values : List Nat) (start count : Nat) : Bool :=
  (List.range count).all fun offset => contains (start + offset) values

def checkExactRange (values : List Nat) (start count : Nat) : Bool :=
  natEqual values.length count && checkDistinct values && allRange values start count

def checkGraceful (labels : List Nat) : Bool :=
  checkExactRange labels 0 13 && checkExactRange (edgeDifferences labels) 1 12

def IsGraceful (labels : List Nat) : Prop := checkGraceful labels = true

def Target : Prop := ∃ labels : List Nat, IsGraceful labels

/-- SHA-256 of the exact canonical candidate bytes: {payload_digest}. -/
def candidateLabels : List Nat := [{label_text}]

theorem candidate_checked : checkGraceful candidateLabels = true := by
  rfl

theorem candidate_isGraceful : IsGraceful candidateLabels := candidate_checked

theorem target : Target := ⟨candidateLabels, candidate_isGraceful⟩

end ProofGraphSpiderS2X6DiscoveryCalibration
'''
    return source.encode("utf-8")


def main(arguments: list[str] | None = None) -> int:
    args = sys.argv[1:] if arguments is None else arguments
    try:
        if len(args) != 1 or Path(args[0]).name != "payload.bin":
            raise RenderFailure("renderer requires the exact candidate input name")
        output_root = os.environ.get("PROOFGRAPH_OUTPUT_DIR")
        if not output_root:
            raise RenderFailure("PROOFGRAPH_OUTPUT_DIR is required")
        root = Path(output_root).resolve(strict=True)
        target = root / "Verification.lean"
        if target.exists() or target.is_symlink():
            raise RenderFailure("refusing to replace generated Lean source")
        source = render(Path(args[0]).read_bytes())
        with target.open("xb") as stream:
            stream.write(source)
            stream.flush()
            os.fsync(stream.fileno())
        return 0
    except (OSError, TypeError, ValueError, RenderFailure) as exc:
        sys.stderr.buffer.write(canonical({"error": str(exc), "schema_version": 1}) + b"\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
