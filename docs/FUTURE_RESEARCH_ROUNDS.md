# Future research rounds

Rounds 1–12 are historical materializers and remain frozen. New rounds start
at round 13 and may use `proofgraph_research.future_round_replay` to replace
the repeated file-boundary code with one declarative preflight and replay.

The replay spec names exact repository source paths, future-workspace paths,
roles, media types, byte lengths, and SHA-256 payload digests. Before creating
a workspace, the engine verifies every source, the parent-snapshot binding,
the total byte ceiling, path separation, and the round-13-or-later boundary.
It then writes a non-authoritative receipt only after all declared files have
been staged. Verification rejects changed bytes, symlinks, missing files, and
extra workspace inventory.

The engine deliberately does not append ProofGraph records, invoke workers or
checkers, choose retry behavior, update a frontier, or infer mathematical or
certification status. A future domain materializer consumes the verified
workspace and remains responsible for those semantics.

Given a canonical JSON `FutureRoundReplaySpec`, the command-line flow is:

```sh
PYTHONPATH=src python3 tools/replay_future_research_round.py materialize \
  --root . --spec round13.replay.json --workspace runtime/round13
PYTHONPATH=src python3 tools/replay_future_research_round.py verify \
  --spec round13.replay.json --workspace runtime/round13
```

`make check-frozen-rounds` verifies the byte length and digest of every round
1–12 script. New shared code must not be imported into those scripts.
