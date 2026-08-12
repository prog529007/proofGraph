# Known-true Phase 1 package

Locked target candidate: there exists a natural number `n <= 8` whose square
is `64`. The exhaustive discovery program emits `n = 8`; an independently
implemented Python checker validates the payload, and Lean proves the checker
sound and derives the target without axioms or `native_decide`.

`problem.yaml`, the acceptance policy, validator registry, implementation
locks, and offline commands are now frozen and verified. The package remains
ineligible for a real campaign until a human supplies a digest-bound semantic
approval for the exact fingerprint in `docs/SEMANTIC_REVIEW.md`. Test fixtures
may construct an approval in memory, but that is not a release approval.
