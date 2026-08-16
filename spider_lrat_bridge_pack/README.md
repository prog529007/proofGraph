# ProofGraph spider/LRAT composition bridge

This isolated Lean package composes the exact graceful-spider SAT encoding with
the strict, verified LRAT checker.  Its campaign-facing theorem requires all of:

1. a finite variable-range audit for the concrete spider encoding;
2. kernel evidence that the canonical DIMACS bytes parse as the declared exact
   formula; and
3. strict replay plus pinned verified-kernel LRAT acceptance for those same
   bytes.

It then derives `¬ ∃ certificate, IsGraceful spider certificate` and transports
that exact counterexample to the negation of the explicit universal target
`∀ spider, ∃ certificate, IsGraceful spider certificate`. A proof digest or
runtime Boolean is not a substitute for either exact-byte premise.
`canonicalParseCheck` exists only as a compiler-executed conformance diagnostic;
no theorem consumes it.

The package contains no UNSAT claim for `S(2^6)`.  That known graceful instance
is instead used as a negative regression guard: the bridge proves that no LRAT
bytes can meet both exact premises for it.
