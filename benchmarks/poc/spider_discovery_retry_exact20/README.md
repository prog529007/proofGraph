# Exact-20 evidence-driven retry

This retained run is a known, non-blind proof-of-concept experiment. It is the
second action selected by the discovery loop after the complete exact-20 run
left two profiles unresolved at a 2,000-node bound. The retry plan was fixed at
20,000 nodes before execution and contains only those two unresolved profiles:

- `S(2,2,2,2,2,10)`, found after 3,339 search nodes;
- `S(2,2,2,2,4,8)`, found after 2,018 search nodes.

Both certificates were checked by the retained primary and independent
graceful-labeling verifiers. The output corpus preserves the earlier
`node_limit` attempts alongside the later checked-positive attempts; it does
not rewrite an inconclusive observation into a counterexample or proof.

The discovery trace was rebuilt from the retained exact-16 through exact-20
sources. Its canonical identities are:

- input corpus: `sha256:64f06c8e46d508150bf778ab6815ce5216744cfa8ac54848ad53815483454dc5`
- before synthesis: `sha256:6603f47779b6126322b166ba7fbe15364d68b626b31bfda361b2c38b47482f0f`
- retry plan: `sha256:fdc64221b8db5077633ffd56ee7ec969419afedea7796fc0173d42fea68bd192`
- retry report: `sha256:73b4c23be176938edc30418e67f1806f7c05227978af4466978880a750f71710`
- output corpus: `sha256:ee7f659790bedc89a0462b9bc6c417aa71b698cb32428cf7492f56d4fba34887`
- after synthesis: `sha256:8ff995c83ed3e70575f827851b1aa50329096c7d7fbbb90be451e2aa5cc3e879`
- trace: `sha256:1dbf5296e21b3538a5452b98765bb55c1947b310a91d33a9c676e6e1550c8e47`

The updated empirical corpus resolves exact layer 20 and proposes the complete
26-profile exact-21 layer next. That proposal is a research prioritization, not
a theorem, and this checkpoint intentionally stops before executing it so the
next POC work can focus on constructive recurrence and proof architecture.

`certificates.json` stores the exact two certificate payloads in base64. The
focused test rebuilds the iteration offline, verifies that both attempts per
retried profile remain present, and replays both certificates without invoking
search:

```console
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src:. python3 -B -m unittest -v \
  tests.test_spider_discovery_retry_exact20_result
```

The runtime journal and CAS are deliberately not retained. All authority,
closure, universal-result, novelty, negative-evidence, and refutation fields
remain false where represented.
