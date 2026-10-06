# Known-answer calibration, not research findings

These small independently specified fixtures exercise diagnostic semantics.
They are already elementary known examples and must not be scored as new
Wegner progress. Qualification should run equally for both arms' toolchains
before the timed research starts, without feeding arm-specific discoveries.

The generated public bundle includes six ready-to-run calibration files:
`calibration-greedy.json`, `calibration-extension.json` and
`calibration-rational.json` should pass; their corresponding
`calibration-rejected-*.json` files should fail. The graph fixtures use the
known star K1,3, whose full square is K4. The selected leaves remain a clique
even when the centre is outside the selected set. The examples below give
additional mathematical interpretations and adversarial checks.

## Full ambient square versus isolated patch

Let the source graph be the path with edges `[[0,1],[1,2]]`. Its square is a
triangle. For target vertices `[0,2]`, the conflict edge `0-2` must remain even
though the common neighbour is outside the target set.

This list-greedy witness should pass:

```json
{
  "profile": "proofgraph.research.wegner-list-greedy/1",
  "source_graph": {"vertex_count": 3, "edges": [[0,1],[1,2]]},
  "vertices": [0,2],
  "list_lower_bounds": [2,2],
  "deletion_order": [0,2]
}
```

Changing the bounds to `[1,1]` should be rejected. Such rejection is about the
submitted sufficient certificate, not a general non-choosability verdict.

For the same path with target `[1]`, boundary colours `[0,null,0]` cannot be a
valid partial distance-two colouring: the endpoints conflict through vertex
1. A fixed-extension witness claiming that boundary must be rejected. The
boundary `[0,null,1]` extends with completed colours `[0,2,1]` and palette three.

## A known complete square

The five-cycle has edges `[[0,1],[0,4],[1,2],[2,3],[3,4]]`, maximum degree two
and square K5. A list-greedy certificate with all five targets, all list bounds
five and deletion order `[0,1,2,3,4]` passes. This checks distance-two closure
and reverse greedy semantics, not a new theorem about the general class.

## Exact arithmetic

A finite system requiring `x = 1/3`, `y = 2/3` and `x+y = 1` accepts solution
`[[1,3],[2,3]]`. A rational replacement `333/1000` for `x` does not satisfy the
first equality. The distinction must survive independently of solver tolerances
or rounded screen output. This says nothing about whether those equations
encode a real discharging proof.

## Scope and malformed inputs

Tests should reject loops, duplicate edges, invalid endpoint IDs, repeated
target IDs, missing deletion vertices, nonpositive list bounds, a vertex of
degree five, malformed rational denominators and unsupported profile strings.
They should also retain the receipt's explicit `planarity_checked: false` for
graph-based evidence. Class membership is not silently supplied by successful
local computation.

The historical author program is optional input, not one of these trusted
fixtures. Replaying its known twelve-colour LP and reductions may be useful
separate calibration, but floating-point output is not a qualified universal
eleven-colour result and an absent upstream licence prevents vendoring its
tables into this pack.
