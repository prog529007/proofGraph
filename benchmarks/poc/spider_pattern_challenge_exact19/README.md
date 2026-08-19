# Exact-19 pattern-guided spider challenge

This is a known, non-blind systems experiment generated using engine code at
commit `33b4a8e`.  The repository
[planning seed](../../../src/proofgraph_spiders/universal_frontier.py) records
literature-reported positive coverage through 34 edges; this experiment does
not refresh that literature status.  It records empirical positive
candidates, not a theorem
and not a CEGIS proof or refutation.  The exact-19 success does not prove
either the proposed edge-count suffix or any proposed fixed-five-arm tail ray.

The retained `corpus.json` combines complete checked-positive exact-16,
exact-17, and exact-18 layers in the project universe of sorted six-arm
profiles whose arm lengths are all at least two.  The exact-16 and exact-17
plans and descriptive reports are in `sources/`; as preparation provenance,
they were reconstructed from sealed completed runtimes by resume with search
hard-disabled.  This standalone package omits those journals and certificate
payloads.  The exact-18 source is the already-retained
`../spider_frontier_exact18/{plan,result}.json`.  Rebuilding from those three
sources (six files) reproduces the corpus, synthesis, and challenge plan
digests exactly:

- corpus: `sha256:8b461a0ebe73e483b3e86317e18df3643b0e3ef7d517ed6c622dd4a734926218`
- synthesis: `sha256:58b64f434154e9dc5c8f52d9d5c0431292b842f7a04fb8c2096c6bd6ed45adf3`
- plan: `sha256:975b66c389c416785ad3768e4c5de68d5299f4dd08ca8af12042266c54f1bb89`

`result.json` records all 14 exact-19 profiles in that project universe as
checked candidates.
`certificates.json` retains their exact certificate payloads in compact base64
and the focused test replays every payload through both retained verifiers.
The source reports assert the same dual-check outcome for exact 16 and 17, but
their certificate payloads are not retained here.  Exact-18 certificate
mathematics are separately retained and offline-replayed by the exact-18 POC.

The corpus is sufficient to replay the retained pattern semantics.  It does
not preserve the discarded exact-16/exact-17 source journals, campaign graphs,
or full Artifact/edge provenance.  Likewise, this package does not retain the
exact-19 SQLite journal, CAS layout, timings, or process state.

Replay without executing any search:

```console
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src:. python3 -B -m unittest -v \
  tests.test_spider_pattern_challenge_exact19_result
```

All authority, closure, universal-result, originality, novelty, negative-
evidence, and refutation fields remain false where those fields are
represented.  Structural scheduling order is not a measurement of solver
hardness.
