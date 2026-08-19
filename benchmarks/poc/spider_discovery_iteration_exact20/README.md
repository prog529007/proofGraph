# Exact-20 closed spider discovery iteration

This retained run is a known, non-blind systems experiment produced with
engine commit `c9addc7`.  The repository planning seed records a
literature-reported boundary through 34 edges; this iteration does not refresh
or extend that literature status.

The iteration composes retained exact-16 through exact-19 source reports into
an input corpus, synthesizes empirical patterns, generates the complete
exact-20 challenge, incorporates its checked report, and synthesizes the next
challenge.  That successful closed feedback composition is not a theorem and
not a CEGIS proof or refutation.

The 20 targets were all attempted.  Eighteen returned certificates that were
checked by both retained verifiers.  The profiles `(2,2,2,2,2,10)` and
`(2,2,2,2,4,8)` reached the 2,000-node limit.  A node-limit result is
inconclusive: it is neither negative evidence nor a counterexample.  The next
challenge therefore remains the current exact-20 layer and contains exactly
those two profiles.

The offline input sources are reconstructed from:

- exact-16 and exact-17 plan/report pairs under
  `../spider_pattern_challenge_exact19/sources/`;
- the retained exact-18 plan/report pair; and
- the retained exact-19 plan/report pair.

`trace.json` strictly binds those sources, both synthesized corpora, both
pattern syntheses, `plan.json`, and the new `result.json`.  The canonical
identities are:

- input corpus: `sha256:8bb9a84f908f8f1339a34dd370709653324933fe688205e9cc6c29e1259b0df8`
- before synthesis: `sha256:b707d89f2334d09a897c20378a08aed2a045860ea8c7005b5689f9a3812acd3d`
- generated plan: `sha256:5fa8b4140b631d023105f9ea13e4465fdd6e8438b78a591e95c4e3977ecd8eb4`
- new report: `sha256:f455584b20f5cc37ae2bb61bbf0592279f98c2866053ea5271f7c240a3631e94`
- output corpus: `sha256:64f06c8e46d508150bf778ab6815ce5216744cfa8ac54848ad53815483454dc5`
- after synthesis: `sha256:6603f47779b6126322b166ba7fbe15364d68b626b31bfda361b2c38b47482f0f`
- trace: `sha256:b770c234b6066e097c9ab483ae9fd55440cef0b307376ce22f1b6488501e8fba`

`certificates.json` retains the exact 18 found certificate payloads in compact
base64.  The focused test rebuilds the trace from retained inputs and replays
all 18 certificates through both verifiers without invoking search:

```console
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src:. python3 -B -m unittest -v \
  tests.test_spider_discovery_iteration_exact20_result
```

The sealed runtime was used only for a zero-worker resume with search
hard-disabled while extracting the descriptive report and certificate bytes.
Its CAS layout, SQLite journal, timings, campaign graph, and process state were
discarded.  All authority, closure, theorem, universal-result, novelty,
negative-evidence, and refutation fields remain false where represented.
