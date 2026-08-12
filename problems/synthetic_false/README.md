# Known-false Phase 1 package

Locked target candidate: every natural `n <= 8` has `n * n < 64`. The
exhaustive search emits `n = 8`; an independent checker verifies that it
satisfies the hypothesis and violates the conclusion, and Lean proves the
formal negation without axioms or `native_decide`.

`problem.yaml`, the acceptance policy, validator registry, implementation
locks, and offline commands are now frozen and verified. The package remains
ineligible for a real campaign until a human supplies a digest-bound semantic
approval for the exact fingerprint in `docs/SEMANTIC_REVIEW.md`. Test fixtures
may construct an approval in memory, but that is not a release approval.
