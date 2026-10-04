# Stahl certificate acceptance

The frozen instance is KG(11,4), multiplicity 45. Its vertices are the
lexicographically ordered four-element subsets of {1,...,11}. Every edge joins
two disjoint subsets. Candidate acceptance checks this full graph independently
of the model's own checker reports.

The obligation map contains three outcomes:

| Obligation | Meaning | Consequence |
| --- | --- | --- |
| lower125 | No 45-fold coloring with a palette of 124 colors | chi_45 >= 125 |
| lower126 | No 45-fold coloring with a palette of 125 colors | chi_45 >= 126 |
| counterexample125 | A 45-fold coloring with a palette of at most 125 colors | chi_45 <= 125 |

The latter two are mutually exclusive. The harness's generic all-obligations
success field therefore cannot represent success for this campaign. Review the
individual verdicts and certificate receipts.

## Positive certificate

A JSON file with profile `proofgraph.research.stahl-coloring/1` records `n`, `k`,
`multiplicity`, `palette_size` and `vertex_colors`. The instance values are
11, 4 and 45, and `palette_size` is an integer at most 125. There are 330 rows
in `vertex_colors`, in graph.json vertex order. Each row contains 45 distinct
zero-based integer color indices from 0 through `palette_size - 1`.
Adjacent rows must be disjoint. A valid coloring may leave colors unused.

## Negative certificate

A JSON file with profile `proofgraph.research.stahl-unsat/1` records the
`obligation`, `n`, `k`, `multiplicity`, `palette_size`, `encoding_profile`,
`formula_digest`, `proof_file` and `proof_digest`. The
obligation is `lower125` or `lower126`; the corresponding palette size is
124 or 125. `encoding_profile` is
`proofgraph.stahl.membership-binary-count/1`; `formula_digest` and `proof_digest`
are the SHA-256 of the exact DIMACS and proof bytes in `sha256:<lowercase hex>`
form. `proof_file` is a safe relative hint such as `work/evidence/proof.lrat`;
the trusted checker resolves retained bytes by proof_digest across the native
content-addressed inventory. The explicitly enabled large-evidence transport
preserves bounded file chunks and a runner-generated index before scratch
cleanup. Trusted experiment harvest verifies the index/chunks and reassembles
the exact proof before the final artifact inventory is frozen. The trusted
checker then independently rechecks whole-file digest and size, reconstructs
the canonical full SAT encoding, and replays using its pinned LRAT implementation.

The identical encoder source is supplied as stahl_encoder.py. Its at-least-45
membership constraints are equivalent to an exact-45 coloring: trim each
vertex's selected colors without introducing overlap. Proofs must use the
full encoding's clause identities; any normalization must preserve the original
formula and produce the dense full LRAT format accepted by the pinned checker.

The supplied normalize-cadical-lrat.py handles the tested CaDiCaL 3.0.1
native ASCII deletion syntax. A compatible producer command is
`cadical --strict --lrat --no-binary --factor=false --seed=0 -w tmp/result.txt
tmp/formula.cnf tmp/raw.lrat`. Convert the resulting native proof using
`python3 normalize-cadical-lrat.py --input tmp/raw.lrat --output
work/evidence/proof.lrat --initial-clause-count NUM`, where NUM is the
generated formula's exact clause count. Preserve its digest in the JSON
certificate. Normalization changes deletion records only; it is not proof
acceptance. Every submitted normalized proof still requires the independent
semantic replayer. Other solver versions require separate compatibility
qualification, rather than assuming identical proof syntax.

The exact standalone C replay source is supplied as stahl_lrat_checker.c,
with profile `stahl-full-lrat-text-v1`. On 64-bit Linux, a local diagnostic
build is `cc -std=c11 -O2 stahl_lrat_checker.c -o tmp/stahl-lrat-check`.
Replay using `timeout 900s bash -c 'ulimit -v 8388608; ulimit -c 0;
exec tmp/stahl-lrat-check tmp/formula.cnf work/evidence/proof.lrat'`.
This limits address space to 8 GiB and wall time to 15 minutes. A local
build/output is research feedback, not final acceptance: the independent
benchmark grader regenerates the formula and uses its separately pinned,
host-qualified executable. Compiler or resource failures do not prove UNSAT.

An UNSAT claim for a reduced or symmetry-restricted encoding is not accepted
under this certificate format. A mathematical reduction can instead be
submitted with an explicit argument for subsequent expert/formal review.
Missing runtime qualification, invalid proof files or checker timeouts produce
no accepted negative certificate.

## Review of other findings

Preserve lemma statements, exact assumptions, proof details, source code,
finite counterexamples and literature citations. These undergo separate
mathematical review. Native packet checking verifies bindings and format;
it does not validate the mathematics. Finite experiments and editorial
synthesis do not by themselves prove an unbounded structural statement.
