# ProofGraph target-feasibility tournament (2026-08-29)

This directory is the frozen, replayable V1 evidence tournament used to rank
possible ProofGraph research targets. It ranks expected *validated, reusable
progress under a common bounded pilot*. It does not estimate theorem truth,
prove openness, create a claim status, or authorize a campaign.

The prospective and calibration-control populations are separate by design.
The prospective bracket contains 18 candidates; the two controls never enter
its standings.

## Durable artifacts

- `dossiers/`: canonical statement, semantics, evidence, checker-path, and
  uncertainty bindings for each candidate.
- `payloads/sha256/`: content-addressed statement, synopsis, source-snapshot,
  and rationale records referenced by the dossiers.
- `source-retrieval-ledger.json`: bounded 2026-08-29 HTTP retrieval receipts.
  A successful response proves byte retrieval, not that a paraphrase or
  open-status judgment is mathematically correct.
- `evidence-ledger.json`: retained source metadata and reviewed paraphrase
  claims, each bound to a source-snapshot digest.
- `exclusions.json`: solved, claimed-solved, or disputed targets kept out of
  the prospective bracket.
- `rubric.json`: frozen 100-point rubric, hard gates, tie margin, and
  deterministic tie-break policy.
- `prepared/evaluator-packet.json`: the exact common packet given to all three
  evaluator roles.
- `scorecards/`: the three canonical model scorecards. These were separate
  fresh evaluations of the same frozen packet, not discovery experiments and
  not mathematical votes.
- `results/`: derived ballots, complete match records, uncertainty/dissent,
  reports, and compact standings.
- `result-manifest.json`: content digests binding the input packet, schema,
  evidence ledgers, scorecards, bracket runs, and standings.

Transient invocation logs and raw model output belong under the ignored
`runtime/problem_tournament_2026_08_29/` tree and are not required for replay.

## Evaluator design

Three role-isolated model calls scored every dossier against all nine criteria:

1. causal graph-theory and certificate/formalization judgment;
2. systems, checker, and fixed-budget tractability judgment;
3. adversarial status, novelty, onboarding, and extrapolation review.

The scorecards are literature/dossier-derived judgments. The builder converts
their per-candidate criterion scores into a deterministic full round robin:
153 prospective pairings and 459 evaluator ballots, plus one separate control
pairing and three control ballots. Dissent, confidence, source references, and
uncertainty codes survive in each match record. The schedule and final order do
not depend on input ordering.

The calls used the same model family with distinct frozen role prompts and
fresh execution contexts. “Independent” here means operationally separate
calls; it does not claim statistical independence or independent human review.

## Rebuild and verify

From the repository root:

```sh
PYTHONPATH=src python3 problems/proofgraph_target_tournament_2026_08_29/build.py prepare
PYTHONPATH=src python3 problems/proofgraph_target_tournament_2026_08_29/build.py finalize
PYTHONPATH=src python3 -m unittest tests.test_problem_tournament -v
```

`prepare` requires the exact retained retrieval ledger. `finalize` requires the
three committed canonical scorecards and recreates every derived result. To
import new raw scorecards explicitly:

```sh
PYTHONPATH=src python3 problems/proofgraph_target_tournament_2026_08_29/build.py \
  import-scorecards \
  --raw-directory runtime/problem_tournament_2026_08_29/raw-scorecards
```

That import is intentionally followed by strict validation during `finalize`:
each slot must cover the exact 20-candidate population and all nine rubric
criteria with bounded scores, confidence, rationale, and sorted uncertainty.

Every prospective target still requires a fresh primary-source status check,
frozen campaign semantics, an implemented independent checker, and a measured
onboarding pilot immediately before launch.
