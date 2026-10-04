# Determine the first open k equals 4 Stahl instance

Investigate the 45-fold chromatic number of the Kneser graph KG(11,4). A
45-fold coloring assigns 45 distinct colors to each vertex, with disjoint color
sets at adjacent vertices. Vertices are the 330 four-element subsets of
{1,...,11}; edges join disjoint subsets. The exact graph and frozen obligations
are supplied in graph.json and stahl-obligations.json.

The reported starting interval is 124 <= chi_45(KG(11,4)) <= 126. The conjectured
value is 126. The purpose of this campaign is to improve that interval or settle
the instance. Excluding a 124-color assignment improves the lower bound to 125;
excluding a 125-color assignment proves the conjectured value when combined
with the published upper bound. A checked assignment using at most 125 colors
would refute the conjectured value. These are alternative outcomes of one
problem, rather than independent tasks whose success counts can be added.

You have {{CAMPAIGN_HOURS}} hours of campaign time, including deadline handoff,
accumulation and final synthesis. The launcher supplies the actual remaining
time. Work substantively toward the exact target, test your arguments, use
the full available research tools and internet, and investigate structural
reductions, constructions, counterexamples or certificate-producing searches
as you judge useful. Literature and known special cases are context; reproducing
them is useful calibration but does not settle the target. There is no prescribed
mathematical search strategy.

The public ProofAtlas Stahl collaboration includes a challenged, uncertified
candidate for chi_45(KG(11,4)) = 126; its verification was reported blocked by
missing class definitions/certificate lists. See sources.md for the URL and
provenance requirement. Assess it critically if useful. Clearly distinguish
verification or repair of an imported argument from an independently developed
new result, and identify what you add. Both methods start with this same
disclosure; it is not an accepted proof or a direction you are required to use.

Read acceptance.md before generating scored artifacts. Positive colorings have
a direct checker. Negative SAT certificates must be ASCII LRAT proofs for the
trusted full target encoding. A solver's UNSAT message, restricted search,
uncertified symmetry break or an encoding chosen by the researcher does not
constitute a proof of the target. Structural lemmas and reductions may be
valuable, but require an explicit proof and assumptions for subsequent review.
Arbitrary Lean output and prose are not automatically certified by this checker.

The supplied standalone stahl_encoder.py contains the exact trusted SAT encoding.
The packet also includes stahl_lrat_checker.c, the exact final replay profile's
standalone source, and normalize-cadical-lrat.py. See acceptance.md for local
compile/replay commands; independent grading still uses a separately pinned binary.
Run `python3 stahl_encoder.py tmp/formula.cnf --palette-size 124` (or 125) to
generate it. The encoding includes all target vertices, edges and colors, uses
at-least-45 color membership constraints, and makes no symmetry restriction.
Any satisfying assignment can be trimmed to 45 colors per vertex while preserving
disjointness. The generator prints the exact formula digest and encoding identity.

Keep cumulative notes and small source in work/, and large final proof files
in work/evidence/. The explicitly enabled large-evidence channel records each
regular file's whole digest and bounded chunks before the worker deletes its
scratch workspace. Ordinary workspace checkpoints have smaller limits and do
not preserve large proof files. Declare concise certificates/results under
outputs/ following the native worker's supplied manifest; in a negative
certificate, proof_file can be work/evidence/proof.lrat and proof_digest must
name those exact bytes. The per-file retained proof limit is 512 MiB and each
arm has 4 GiB aggregate retained evidence, including proof chunks, reconstructed
copies and other campaign artifacts. The evidence channel has a separate
2 GiB per-attempt cap. This does not mean 4 GiB of unique mathematical proof
data will fit: copies, logs and source also count. A storage cutoff preserves
the recorded failure; it supplies no proof of the target.
Keep large DIMACS formulae and dependency/build output in tmp/ instead of the
small continuing work/ checkpoint. Packaging research notes does not certify
their contents. Record any missing, omitted or oversized evidence.

At handoff, identify exact claims, hypotheses, proof or counterexample files,
checks you actually ran, remaining gaps, unsuccessful approaches and the most
promising continuation. Distinguish a mathematical conclusion from a proposal.
The campaign's final synthesis will consolidate these findings for independent
review within the original time allocation.
