# Distributed child-campaign portfolios

Historical record. Commands, readiness statements and priorities below describe
the recorded implementation or experiment, not current operating instructions.
Use the [documentation index](../../README.md) and
[current architecture](../../ARCHITECTURE.md) for today's framework.

Status: bounded backend POC. The implementation is
`proofgraph_research.distributed_portfolio`. It adds explicit lemma sharding
and coordinator-owned joins while preserving the existing single-writer
research journals and core closure boundary.

This layer answers one question: how can several independently journaled child
campaigns be collected into one exact input for a parent campaign action? It
does not decide whether a child lemma or the parent theorem is mathematically
proved.

## Public sequence

1. Create a `ChildCampaignShardSpec` for every child campaign. Each shard binds
   the exact parent campaign and root question, the complete child
   `ResearchCampaignSpec`, its normalized lemma scope, and its required terminal
   outcome.
2. Create a `PortfolioShardPlan`. The plan binds the parent campaign and scope,
   all child shards, the coordinator identity, the intended parent action,
   worker and checker identities, and one `EXACT_UNION_COVERAGE` obligation.
3. Run each child through its own ordinary, single-writer `ResearchJournal`.
   Once a child is terminal, call
   `load_terminal_child_campaign_dossier(...)`. The dossier commits to the
   exact campaign specification, decision chain, step-terminal chain, campaign
   terminal, final frontier, counts, and stop reason.
4. Call `prepare_coordinator_join(...)`. It replays every child journal,
   classifies missing, conflicting, or failed dossiers, and independently
   checks the supplied coverage certificate. Success returns a
   `CoordinatorJoinHandoff`.
5. Submit that handoff as one normal action in the parent campaign. Its target
   is the exact handoff bytes; its contexts are exactly the child dossier bytes
   and coverage payload. The action must use the identities pinned by the plan.
6. The parent worker emits `parent_join_evidence(...)`, the pinned checker
   accepts those exact bytes, and the parent adapter references the accepted
   output in its `ResearchGraphDelta`. The coordinator then appends the normal
   parent `ResearchStepTerminal`.
7. Call `issue_coordinator_join_receipt(...)`. It replays the children and
   coverage again, then requires the exact coordinator decision, action,
   checker result, promoted output, adapter delta, and parent terminal.

The minimal API shape is:

```python
from proofgraph_research.distributed_portfolio import (
    issue_coordinator_join_receipt,
    load_terminal_child_campaign_dossier,
    parent_join_evidence,
    prepare_coordinator_join,
)

dossiers = tuple(
    load_terminal_child_campaign_dossier(
        plan,
        shard.shard_digest,
        child_journals[shard.child_campaign_spec.campaign_digest],
    )
    for shard in plan.child_shards
)

preparation = prepare_coordinator_join(
    plan,
    dossiers,
    child_journals,
    coverage_certificate,
    coverage_payload,
    coverage_validator,
)
handoff = preparation.handoff

# The coordinator now schedules one ordinary ProposedResearchAction:
#   target_digest   = handoff.payload_digest
#   context_digests = handoff.context_payload_digests
# The worker returns parent_join_evidence(plan, handoff, action).to_bytes().
# The pinned checker accepts that output, and the parent adapter includes its
# payload digest in the journaled delta's opaque_observation_digests.

receipt = issue_coordinator_join_receipt(
    handoff,
    dossiers,
    child_journals,
    coverage_payload,
    coverage_validator,
    parent_journal,
)
```

`prepare_coordinator_join` and `issue_coordinator_join_receipt` are
deterministic over their exact journal and byte inputs. Duplicate submission of
the same dossier is idempotent. Different dossiers for one shard are a
conflict, not a race winner.

## Authority boundary

Every canonical record in this module fixes:

```text
authority_effect = "none"
closure_created = false
authoritative_status_created = false
```

A child dossier proves only that one exact research campaign journal reached
one exact terminal state. `ResearchStopReason.COMPLETED` is not a theorem
status. Likewise, accepted scope coverage establishes only the domain
validator's stated relation between normalized scopes; it does not establish
the truth of any child claim.

The join receipt proves an operational handoff fact: the pinned coordinator
replayed the portfolio, the pinned parent worker/checker route accepted exact
join evidence, and the parent adapter consumed that evidence in one journaled
action. The receipt is not an `EvidenceEdge`, `DependencyClosure`, or
`ClosureRecord`.

For an authoritative theorem join, a domain adapter must still produce the
normal core objects and validations: child claims and eligible child closures,
a closing parent evidence edge, assembly evidence, validated exact coverage, a
dependency closure, policy-required validation/audit/reproduction records, and
an eligible parent `ClosureRecord`. Existing core closure code remains the only
source of policy-relative claim status.

### Why a shared CAS remains inert

Content-addressed storage establishes byte identity and durability, not
authority. Merely publishing child dossiers, a handoff, or apparent join
evidence into a common CAS cannot produce a receipt or close the parent.

The receipt path additionally requires:

- each dossier to match replay of its named terminal child journal;
- the handoff, dossier, and coverage bytes to be explicit inputs of the pinned
  parent action;
- a valid checker result over the exact parent output;
- promotion through the existing journal path;
- consumption of that output by the parent adapter delta; and
- a single coordinator-owned parent step terminal.

An ambient blob with the same subject matter but no exact action/journal
binding is ignored.

## Tested guarantees

`tests.test_research_distributed_portfolio` covers:

- deterministic terminal-dossier and observation replay;
- idempotent duplicate dossier delivery;
- visible rejection of a missing child;
- conflict quarantine for competing dossiers on one shard;
- rejection of terminal children with failed steps;
- rejection of an invalid exact-union coverage payload;
- failure to issue a receipt when all bytes exist in shared CAS but no parent
  join action exists;
- successful receipt only after the pinned parent checker and adapter path;
- rejection when the checker accepts output but the adapter delta does not
  consume it; and
- deterministic receipt replay.

The module is included in both `make check-portable` and
`make check-distributed-poc`.

## Explicit nonclaims

This POC does not implement:

- authoritative lemma or theorem closure;
- multi-writer journals, simultaneous parent action waves, or consensus;
- dynamic worker/VM membership or work stealing between campaigns;
- automatic theorem decomposition or scope-certificate discovery;
- transport, HTTP, broker, UI, or launcher changes;
- retry policy for several different parent join attempts;
- production failover, Byzantine tolerance, or a blockchain; or
- proof reuse between unrelated problem versions without an explicit domain
  transport and fresh core validation.

The current design intentionally permits one coordinator-owned join action per
exact handoff. Broader dynamic portfolio scheduling should be a separately
versioned extension after this single-writer POC has been exercised on a real
domain adapter.
