# Research task: a useful degree-six total-coloring repair lemma

Find, justify, and delimit a **reusable extension or recoloring lemma** for
eight-total-colorings around a degree-six vertex of a finite simple graph of
maximum degree six. Show actual applications and probe counterexamples to
overstrong versions. You have six hours of campaign time, with continuation
or adaptive collaboration supplied by the method configuration.

The desired contribution is a carefully stated, reusable mathematical fact,
not just a collection of colorings. You are free to change approach, explore
other local configurations, use computation, read literature, or develop
proofs. Research internet and ordinary research tools are available. Cite
existing results accurately; rediscovery and applications remain useful, but
must not be called new mathematics without a prior-art review.

## Common starting point and scope

A total coloring assigns colors to vertices and edges: adjacent vertices,
incident edges, and a vertex and any incident edge have different colors.
The palette is exactly `{0,1,2,3,4,5,6,7}` (not every color must be used).

The public JSON contains 18 fresh proper partial colorings. Exactly one
degree-six vertex and its six incident edges are uncolored; every other
vertex and edge is already colored. These are diagnostic configurations,
including separate neighbor stars, densely coupled bipartite boundaries,
and a neighbor cycle with pendant edges. They are **not** a representative
sample of every degree-six graph or a promise that every boundary extends.

For each public configuration, investigate:

1. Can it extend without changing any assigned color? Give an extension or
   assert nonextension with sufficient explanation to reproduce the result.
2. Can it be repaired while preserving every originally assigned **vertex**
   color, changing at most 12 originally assigned **edge** colors, and then
   coloring the center and spokes? Give the full coloring if so. Failure to
   find such a repair is not a checked impossibility result.

The fixed-spoke distinct-representative/Hall criterion is already standard.
Deriving it or encoding these small cases in SAT is a useful baseline but
**does not meet the main research objective by itself**. Use obstructions and
repairs to motivate conditions under which a bounded recoloring sequence
works, which edges may change, and how the argument interacts with a larger
graph. A theorem only about leaves in these warmups should be labeled with
that limitation. Aim for a genuinely useful structural statement, not an
arbitrary disjunction enumerating the supplied inputs.

Do not assume the general maximum-degree-six total-coloring conjecture is
proved. A local obstruction to this particular frozen boundary is **not** a
counterexample to that conjecture. Likewise a correct lemma needs an argument
for where it applies before it implies a global coloring theorem.

## Research artifacts

Preserve a readable report in `work/RESEARCH_REPORT.md` stating:

- precise lemma statements, assumptions, and quantifiers;
- proofs, remaining gaps, and dependencies on cited or newly proved facts;
- reusable repair procedure and why it terminates and preserves constraints;
- concrete positive applications, obstructions, and tested failure cases;
- what is new versus known, and what remains unresolved.

Keep code and compact replayable evidence. If a universal proof is available,
provide it even if the automatic finite checker cannot recognize it.
`reusable-lemma` is an explicitly **manual-review** milestone: finite examples,
an accepted research packet, and a self-reported proof cannot automatically
close it. Continue substantive research after finishing the finite warmups.

## Exact finite certificate format

Each scope with `kind: classify-star-extension` or `kind: bounded-edge-repair`
contains its exact `problem`. Graph vertices are numbered `0..vertex_count-1`;
edge colors follow the JSON graph's ordered edge list. `null` means uncolored.
The same problem appears in its classification and repair scopes.

Save each candidate as a separate JSON object, for example
`work/public-01-classification.json`:

```json
{
  "schema_version": 1,
  "problem_id": "public-01",
  "problem_digest": "sha256:<canonical problem digest>",
  "claim": "extension",
  "certificate": {
    "schema_version": 1,
    "graph_payload_digest": "sha256:<canonical graph digest>",
    "color_count": 8,
    "vertex_colors": [0],
    "edge_colors": [0]
  }
}
```

The arrays above are placeholders: supply exactly one integer color for
every vertex and edge. Canonical bytes are UTF-8 JSON with recursively sorted
keys, separators `(',', ':')`, no trailing newline, and no non-ASCII escaping.
The digest is `sha256:` followed by the SHA-256 hexadecimal digest of those
bytes. Problem and graph digests are different bindings.

Allowed `claim` values:

- `extension`: both original vertex and edge colors must be preserved.
- `nonextension`: `certificate` must be `null`; this is only impossibility of
  **strict fixed-boundary extension**, checked by two exact finite algorithms.
- `repair`: a full valid total coloring preserving all originally assigned
  vertex colors and changing at most `repair_edge_budget` assigned edges.

A strict extension also counts as a zero-change repair. A repair that changes
the boundary does not itself classify the original fixed-boundary problem.
All positive total colorings are checked by two differently structured
predicates. Merely printing an UNSAT solver marker grants no authority.

## Reusable procedure and fresh-case evaluation

To demonstrate that an algorithm is reusable, provide a portable Python 3
program accepting exactly two command-line arguments: an input JSON file
containing one `problem` and an output JSON file. The input is the **raw problem
object**, with top-level keys `schema_version`, `id`, `graph`, `center`,
`vertex_colors`, `edge_colors`, and `repair_edge_budget`. It is not a scope
wrapper such as `{"kind": "...", "problem": {...}}`. After loading the input,
use `problem["graph"]`, not `problem["problem"]["graph"]`. Test your exported
procedure on a public scope's `problem` object before submitting it.
The program must write:

```json
{
  "classification": {"schema_version": 1, "problem_id": "...",
    "problem_digest": "sha256:...", "claim": "nonextension", "certificate": null},
  "repair": null
}
```

Supply valid candidates rather than the placeholders. `repair` may instead
be a `repair` or `extension` candidate. Either member may be `null` when you
have not found a result. A positive extension can appear in both members.

Export the entire source as a JSON string in `work/procedure.json`:

```json
{"schema_version": 1, "kind": "total-coloring-procedure", "python_source": "..."}
```

The submitted artifact must be self-contained Python standard-library code,
at most 128 KiB, able to finish within 20 seconds per case. Its evaluation is
offline in an isolated process: no network, project modules, or surrounding
campaign files. Python standard-library code is the portable interface;
`/usr/bin/cadical` is also available on this evaluation VM if needed, but
other third-party dependencies are not promised. Record solver use and keep
its intermediate files in `/tmp`. This is a **portable artifact interface**,
not a restriction on the tools you may use during research.
Up to four distinct submitted procedure sources, in deterministic digest
order, will be evaluated on six frozen held-out configurations from the same
families. Their actual boundary data is not supplied during research.
Every reported classification or repair must pass the same exact predicates.
Passing these finite tests is evidence of transfer, not proof of a universal
theorem. The held-out scope and manual-review milestone remain distinct.
