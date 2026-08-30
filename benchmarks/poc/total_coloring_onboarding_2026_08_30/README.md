# Total Coloring onboarding measurement — 2026-08-30

This authority-inert local run exercised the smallest honest target lane on the
8-vCPU ProofGraph VM. Five frozen cases were each run three times under a
10-second solver cap with no network access.

Results:

- the three-color `K2` positive control produced a complete model accepted by
  both existing SAT-model replayers;
- the deliberately impossible two-color `K2` control returned the expected
  `refuted_candidate` marker, with explicitly **no negative authority** because
  no proof was requested;
- `K1,6`, `K7`, and `K6,6` all produced stable eight-color models;
- each target model decoded to the direct certificate, passed both target
  predicates, and was consumed into a digest-bound recoloring handoff; and
- the largest case had 384 variables, 3,696 clauses, and a 43,263-byte exact
  formula; its three local producer runs each took 3 ms.

The solver was the installed CaDiCaL 2.1.3 binary, recorded by exact SHA-256,
and was used only as an untrusted candidate producer. These measurements show
that syntax, positive replay, and causal consumption are cheap. They say
nothing about universal proof difficulty, useful research-node yield, or
counterexample coverage.

The next scientifically informative run is a model-worker bake-off over frozen
partial-color extension and recoloring obligations, not a larger collection of
easy fully colorable graphs. See
[`docs/TOTAL_COLORING_ONBOARDING.md`](../../../docs/TOTAL_COLORING_ONBOARDING.md).
