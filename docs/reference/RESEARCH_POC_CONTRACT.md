# Research POC contract

Status: experimental coordination and implementation contract. It confers no
semantic approval, campaign activation, closure eligibility, or mathematical
claim status.

## Purpose

The research POC connects existing ProofGraph primitives into an adaptive
`propose -> execute -> check -> interpret -> repeat` loop. It does not create a
second certification runtime. Research findings use the same canonical
identity scheme and core claim, scope, artifact, and edge record types as
certification, but remain explicitly non-authoritative until separately
promoted through the strict workflow. Promotion retains applicable
claim/scope/artifact identities and adds a new certified evidence edge; a
research `tests` edge is not relabeled as `verified_by` or `refutes`.

## Reuse boundary

The POC imports these implementations directly and must not copy them:

| Need | Existing implementation |
| --- | --- |
| Worker request and per-action budget | `proofgraph.research.ResearchNodeEnvelope` |
| Worker callable and opaque outputs | `ResearchWorker`, `wrap_worker_outputs` |
| Submission and telemetry binding | `ResearchSubmission`, `ResearchNodeTelemetry` |
| Canonical JSON and record identity | `proofgraph.canonical` and `StrictModel` |
| Immutable payload and quarantine storage | `FilesystemContentAddressedStore` |
| Append-only records | `SQLiteLedger` |
| Claims, artifacts, edges, and graph validation | `Claim`, `Artifact`, `EvidenceEdge`, `ClaimGraph` |
| Sandboxed subprocess execution | `LocalExecutor` and `ExecutionRequest` |
| Domain normalization and codecs | Existing registered domain-pack implementations |
| Spider certificate acceptance | Existing primary and independent graceful-labeling checkers |

The new package adds only missing research-level cross-bindings:

- a digest-bound action-to-envelope/worker/checker binding;
- a raw checker outcome that the framework binds to exact action identities;
- pure proposal/delta bundles carrying newly generated hash-checked bytes;
- research-only assessments that cannot become `ClaimStatus`;
- authority-inert graph deltas with combined-state reference validation;
- an immutable state view and domain/checker protocols;
- later, an append-only completed-step chain and aggregate campaign budgets.

The first POC selector consumes the adapter's deterministic ordered proposal
tuple. The adapter may change that order from accumulated state, but identical
state must yield identical ordering. The production `CandidateAction` is not
copied or populated with substitute meanings: it requires real Claim/NodeSpec
bindings and has no canonical wire representation. A later one-way projection
may reuse `DeterministicScheduler` once research actions genuinely carry those
core records.

`ResearchTranscript` remains an export format, not campaign state: it has a
256-entry cap and repeats embedded base64 payloads. `CampaignRunner` and
`RuntimeWorkspace` remain certification tools: they require frozen plans and
activation records and cannot grow a result-derived frontier.

## Authority boundary

- Research records fix `authority_effect` to `none`.
- Research deltas reject `verified_by`, `refutes`, and `formalizes` evidence
  edges. They may retain proposed `decomposes_into` and `alternative_route`
  architecture, but the POC never invokes structural closure or issues a
  `ClosureRecord` from it.
- A valid candidate check is evidence about exact bytes, not a proof or
  disproof of the target claim.
- Evidence-bearing assessments must resolve to Artifacts whose exact payload
  digests were checked in that attempt. Graph and Artifact references are
  checked over the complete prior-state-plus-delta union.
- Timeout, node-limit exhaustion, worker failure, and unproved solver UNSAT are
  inconclusive.
- No POC module registers records with the certification runtime or imports
  approval, activation, closure, or result-identity machinery.

## Branch seam

The campaign branch owns only new `proofgraph_research` campaign, journal,
scheduling, and worker-registry modules. The spider workbench branch owns only
new `proofgraph_spider_research` modules. This contract document,
`proofgraph_research/{__init__,models,protocols}.py`, and its contract test are
frozen after both branches fork. Existing core, spider, package, lock,
registry, and calibration paths remain unchanged throughout the POC; the
integration branch owns shared CLI/docs/CI wiring, not lock rotation.

For withheld rediscovery experiments, workers run in a scratch subprocess with
an explicit source allowlist. The default in-process worker and default
`LocalExecutor` read roots are not a sufficient knowledge boundary because the
repository may already contain the retained answer.
