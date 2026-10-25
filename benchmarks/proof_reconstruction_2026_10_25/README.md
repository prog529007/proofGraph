# List-coloring proof reconstruction

This batch compares adaptive ProofGraph, eight native Codex researchers with one
shared notebook, and one native Codex researcher. Galvin's bipartite multigraph
list-edge-coloring theorem runs first; Thomassen's planar five-choosability theorem
runs next. Each arm has nine elapsed hours, including one hour for final checking
and writing. All roles use `gpt-6.1-sol` with `xhigh` reasoning.

The task is to construct a complete proof and a polynomial algorithm, not just
produce valid colorings on a few graphs. Every arm receives the same task statement
concatenated with [common-background.txt](common-background.txt). Full local tools
remain available, while both hosted search and command networking are disabled;
model-service connectivity remains available. Classical proofs may already be in
model training data, so these are **proof reconstruction** experiments.

The [protocol](protocol.json) defines resources and scoring. Evaluator references
in `EVALUATOR_SOURCES.json` and private held-out cases are never researcher inputs.
Finite output checks, mathematical proof review and complexity assessment are
separate measurements. The two controls share a host; report measured resource use
and contention rather than treating their allocations as dedicated equal compute.

An additional [MATEK comparison](matek_protocol.json) is queued on Galvin after the
two three-arm tasks. It uses pinned, unmodified MATEK 0.9 with eight research slots
and a native access/deadline adapter. It starts with fresh conversations and an
empty graph. This is a separate sequential arm, not a second repetition. Its
transport canary must pass after the previous campaigns release their logins;
preparation alone is not evidence that MATEK research has started.

The [launch record](launch.json) records the observed batch state, frozen source
and actual clocks. Researcher files, private credentials and evaluator cases are
kept out of this public record. The closed boundary permits sandbox-local process
metadata; credentials, private logs and their process-root aliases are denied.
