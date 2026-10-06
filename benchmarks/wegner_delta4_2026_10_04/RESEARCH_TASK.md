# Improve square colouring for planar graphs of maximum degree four

Investigate the following universal statement:

> Every finite simple planar graph G with maximum degree at most four admits a
> vertex colouring with at most eleven colours in which distinct vertices at
> distance one or two in G receive different colours.

Equivalently, prove chi(G^2) <= 11 for the whole class, or produce a rigorously
verified counterexample to that statement. G^2 has the same vertices as G and
an edge between each pair of distinct vertices whose distance in G is at most
two. Disconnected graphs, small graphs and vertices of degree below four are
included. The word planar refers to G, not its generally nonplanar square.
There is no restriction on order, girth, face size or connectivity unless you
explicitly state and justify it in a partial result.

The supplied starting literature reports a universal twelve-colour theorem.
Wegner's conjectured bound for this class is nine. Eleven is this campaign's
main improvement target, not an assertion that eleven is optimal and not a
limit on stronger discoveries. Distinguish ordinary colouring from list
colouring, relaxed neighbourhood colouring and mixed packing colouring.
Related results about those variants do not by themselves settle this target.
Read sources.md for primary references and the bounded pre-campaign status
check; verify later literature yourself when relevant.

You have {{CAMPAIGN_HOURS}} hours of campaign time, including final deadline
handoff, accumulation and synthesis. The launcher supplies the actual
remaining time. Use the full available research tools and internet. Develop
proofs, reductions, constructions, counterexamples and auxiliary results as
you judge useful. There is no prescribed proof method or fixed list of
research branches. Adaptive discoveries should determine subsequent work.

One available starting point is the published twelve-colour proof and its
author code. The code revision and file identities are recorded in
source-lock.json. The optional on-host checkout is historical research input,
not trusted benchmark verification. Its reductions are for twelve colours;
do not use its excluded configurations as proven eleven-colour reductions.
Reproducing known results or repairing an imported argument is calibration
or verification work, not automatically new mathematics. Identify sources
and your additions precisely. You are free to use another approach entirely.

Read acceptance.md before making certificate claims. The supplied
wegner_certificate_tools.py can independently replay bounded local list-greedy
certificates, fixed-boundary colouring witnesses and exact rational finite
systems. These receipts are useful building blocks, not a verifier for the
universal planar theorem. A successful search, solver status or accepted
native packet does not promote a conjecture to a mathematical proof. The
universal target and new general lemmas require separate mathematical review.

Pay particular attention to the meaning of reductions. Specify the ambient
graph hypotheses, the patch and its possible boundary identifications, the
smaller graph and why it remains simple, planar and within the degree bound.
Show how any required colouring of that smaller graph extends back to G,
including distance-two constraints created through vertices outside a patch
or through removed vertices. An induced patch's square can omit conflicts
present in the ambient graph. A single successful boundary colouring is not
an all-boundaries extension theorem. A list argument must justify both its
list-size lower bounds and the quantifiers over allowed lists.

If using discharging, retain exact rules, the configurations to which they
apply, proofs that exclusions are reducible for the claimed palette and the
reason the enumeration covers every relevant neighbourhood. Finite LP
feasibility is conditional on that modelling. Face sizes are unbounded:
testing only small faces does not justify a cutoff. Any compression of large
faces needs a proved uniform argument. Floating-point approximations and
rounded rule tables are discovery feedback, not exact feasibility proofs.

A full theorem is ambitious. Independently justified new reductions,
structural lemmas, more powerful extension arguments, exact certificates for
genuine bottlenecks and clearly delimited general subclasses can be meaningful
progress even without a final theorem. State precisely what each establishes,
how it relates to the main objective, what is already known and what remains
unproved. Do not equate counts of checked local instances with research quality.

Keep cumulative notes and small executable source in work/. Preserve the exact
input, output and commands for useful computations; keep throwaway build and
large search files in tmp/. Follow the native worker's supplied manifest when
declaring outputs. At handoff, leave a readable final report with a claim
inventory, explicit hypotheses, proofs or counterexample files, source
attribution, independently replayable evidence, actual checks performed,
failed approaches and unresolved gaps. Separate established facts from
experimental evidence and proposals. The final synthesis should expose these
distinctions and identify the strongest defensible continuation.
