# Mathematical acceptance and local evidence

The main target is a universal ordinary eleven-colour theorem for the square
of every finite simple planar graph with maximum degree at most four. A
generally valid nine- or ten-colour theorem would also imply it. A valid
counterexample to eleven square colours would refute the target and Wegner's
nine-colour conjecture; it requires its own independently reviewed graph and
uncolourability proof, not a search failure.

## Scored claims require mathematical review

The frozen obligation IDs are `universal11` and `new_reduction`.

- `universal11`: the unrestricted universal eleven-colour statement. There is
  no supplied automatic checker for this infinite class.
- `new_reduction`: a substantive new mathematical lemma or reduction relevant
  to that statement, with explicit hypotheses and proof. The identifier does
  not restrict research to local discharging reductions.

Both are manual-review obligations. The automatic benchmark outcome remains
unproved for them even when the campaign produces excellent results. Do not
interpret that field as evidence that no progress occurred. Conversely, native
packet validation, an accepted local certificate or editorial synthesis does
not establish either obligation. Retain a separate reviewed claim inventory
and make the review level visible in reports.

For each substantive claim, supply its exact statement, graph class, palette,
proof, dependencies, source attribution, computational evidence and remaining
gaps. Distinguish known-result reproduction, an independently repaired
argument, a new restricted-class theorem and a new universal theorem. Novelty
needs a literature check; local certificate counts are not a novelty score.
Unsupported steps prevent a complete theorem verdict but need not erase
correct independently useful lemmas.

### Universal proofs and reductions

A complete proof must cover graphs of arbitrary order. Assumptions such as
two-connectivity, minimum degree three or absence of a configuration require
valid reductions for the claimed palette; they are not granted by the task.

For a local reduction, specify the configuration including degree and embedding
hypotheses, allowed external identifications and the smaller graph operation.
Prove that the smaller graph stays in the claimed class and is smaller under
an explicit induction order. Explain which colourings extend and why the
needed boundary colouring exists. Preserve all ambient distance-two conflicts,
including paths through removed or external vertices. Squaring an isolated
induced patch may lose such constraints.

For a list-colouring argument, justify the lower bound on every available list
and the quantifiers over all permitted lists. One colouring of one list
assignment does not show choosability. An over-approximation that adds conflict
edges or shrinks lists can yield a sound sufficient certificate if its relation
to the ambient problem is proved; omitting necessary conflicts cannot.

For discharging, separate four obligations: charge conservation and the initial
total, coverage of all neighbourhood types, nonnegative final charges under
the exact rules, and reducibility of every exclusion. Arbitrary face lengths
need a uniform argument. A truncated finite LP proves only its finite rows
until that bridge is supplied. Historical twelve-colour exclusions, floating
point solver feasibility and rounded rules do not establish these obligations
for eleven colours.

Formal proof files, if supplied, must identify the exact theorem statement,
imports and assumptions and permit independent replay. Arbitrary Lean code
or a successful compilation is not automatically a proof of this target.
This benchmark makes no claim that every submitted argument is Lean-certified.

## Supplied bounded diagnostic replay

The independently written `wegner_certificate_tools.py` uses only the Python
standard library. Run:

```sh
python3 wegner_certificate_tools.py path/to/certificate.json
```

Its supported profiles check exactly the scopes below. The checker rejects
malformed or unsupported certificates. A checked receipt includes explicit
scope and digest bindings, and records that it has not proved the universal
eleven-colour theorem, assessed novelty or supplied a formal-kernel theorem.
The campaign evidence harvest retains these receipts separately from manual
theorem verdicts. Source code or command outputs authored by a researcher are
not substituted for this independent replay.

Graph-based profiles use:

```json
{
  "vertex_count": 3,
  "edges": [[0, 1], [1, 2]]
}
```

Vertices are `0` through `vertex_count - 1`, with 1 through 256 vertices.
Each edge is an ordered pair `u < v`; duplicates and loops are rejected.
Maximum degree may not exceed four. The helper checks these finite graph
properties but does **not** certify planarity or any embedding hypotheses.
Consequently an accepted receipt cannot authorize calling its input a planar
configuration. Supply an independently checked embedding or mathematical
planarity argument when a theorem depends on it.

### Arbitrary-list greedy certificate

Profile: `proofgraph.research.wegner-list-greedy/1`.
Fields: `source_graph`, `vertices`, `list_lower_bounds`, `deletion_order`.
`vertices` is the distinct set of target vertex IDs; list bounds are positive
integers at most 256 aligned with that list. `deletion_order` permutes the
targets. All named fields are required; extra fields are rejected.

The helper computes the **full source graph's square first**, then restricts
that conflict graph to the target set. At each deletion, the corresponding
list lower bound must exceed the number of still-present target neighbours.
Reversing that order gives a greedy colouring for every assignment of lists
meeting those bounds on this finite conflict graph.

Thus the receipt is an arbitrary-list sufficient result, not merely one sample
colouring. It does not prove that a symbolic planar configuration always has
this conflict graph or these list bounds. That ambient-to-local bridge remains
a mathematical proof obligation. Failure means this certificate did not
establish choosability, not that choosability or reducibility is false.

### One fixed-boundary extension witness

Profile: `proofgraph.research.wegner-fixed-extension/1`.
Fields: `source_graph`, `vertices`, `palette_size`, `boundary_colors`,
`vertex_colors`. Colour indices are zero-based. `boundary_colors` has one
entry per source vertex, with null exactly at the target vertices and fixed
colour indices elsewhere. `vertex_colors` supplies the completed colouring,
one entry per source vertex. The palette size is an integer from 1 through 256.

The helper checks the prescribed boundary and the completed colouring against
all conflicts in the full source graph's square. This establishes one extension
for one finite ambient graph and one boundary colouring. It is **not** an
all-boundaries extension theorem, proof of arbitrary list choosability, complete
colourability search or universal reduction. A rejected boundary witness proves
no global impossibility statement.

### Exact rational finite-system witness

Profile: `proofgraph.research.wegner-rational-system/1`.
Fields: `system`, `solution`. The system supplies `variable_count` and
`constraints`; each constraint supplies `coefficients`, `relation` and `bound`.
Relations are `<=`, `>=` or `=`. Coefficients, bounds and solution entries are
exact `[numerator, denominator]` integer pairs, not decimal approximations.
The helper replays every supplied constraint using exact rational arithmetic.
There may be 1 through 128 variables and 1 through 1,024 constraints.
Denominators must be positive, and numerator magnitudes and denominators may
not exceed `2**256 - 1`. Non-reduced rational pairs are allowed. JSON booleans
and floating-point numbers are not integer fields. Certificates are limited
to 2 MiB and must have exactly the specified fields.

This certifies feasibility of exactly the finite supplied system. It does not
prove that the rows faithfully encode a planar discharging argument, cover all
neighbourhoods or that the exclusions are reducible. It also does not prove LP
optimality or infeasibility. State the meanings of variables and rows and retain
the derivation needed to connect this receipt to mathematics.

## Retention and final report

Keep small certificate JSON, their exact defining inputs, source and proof
notes in the continuing workspace. Declare useful certificates in native output
manifests; packaging is not semantic acceptance. Throwaway search/build output
belongs in scratch, and checkpoint/storage limits still apply. Record omitted
or unrecoverable evidence rather than treating an unattested log as a proof.

At the deadline, the final report should identify the strongest defensible
claims, how they improve on known work, which evidence has independent replay,
the universal or novelty gaps, unsuccessful approaches and a specific
continuation. Comparisons between benchmark arms should consider mathematical
validity, generality, novelty and relevance, not just packets or local checks.
