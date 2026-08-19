# Universal six-arm spider discovery campaign foundation

Status: **SOURCE-ONLY PREAPPROVAL; UNRESOLVED; INELIGIBLE**.

This directory freezes the authority-inert foundation for the first structured
discovery campaign on the conjecture that every sorted six-arm spider with
arm lengths `2 <= a1 <= ... <= a6` is graceful.  It extends the earlier
planning seed in `problems/spider_six_arm_universal/`; it does not replace that
seed or turn it into a frozen ProofGraph problem.

The generation boundary is deliberately open.  An LLM research worker may
emit arbitrary bounded blobs and files; it does not need to know a ProofGraph
schema or classify its thought.  The framework retention adapter records one
free-form Markdown `DiscoverySubmission` summary/envelope plus the exact
digests of retained attachments.  A submission may mix a proof idea, failed
avenue, computation, literature lead, reduction, or construction.  The
adapter envelope binds the seed/frontier and an optional exact scope hint, but
it is permanently untrusted and has no claim-status effect.

Downstream adapters may turn a submission into a typed formal-lemma,
construction, or exact-counterexample-compound candidate.  The names
`Validated*Candidate` mean only that the wire value binds the complete set of
named validator-result digests expected for later review.  Parsing that shape
does not prove those results exist, replay them, accept them under policy, or
grant authority.  Every such value carries `authority=false`,
`confers_claim_status=false`, `claim_status="none"`, and
`schema_shape_is_not_validation=true`.

`scope.catalog.json` distinguishes the universal root, two literature/search
regions, the restricted hub-zero five-arm auxiliary, a canonical affine
constructive family, and an exact singleton exemplar.  The exemplar is a
scope only; it asserts neither gracefulness nor nongracefulness.

`statements.catalog.json` freezes the unresolved root, the hub-zero premise,
the still-open safe-zone assembly obligation, and the kernel-facing
conditional dependency theorem.  The conditional theorem does not establish
the premise, the assembly obligation, Proposition 3.8 as a completed route, or
the universal root.

## Registration is not acceptance

Applications may explicitly construct the codec registration only by passing
a separately reviewed implementation-closure digest:

```python
universal_spider_domain_registration(
    reviewed_implementation_digest=reviewed_digest,
)
```

That call only makes canonical codecs addressable in an application-owned
domain registry.  It is not an acceptance-policy allowlist and cannot approve
or activate this package.

## Deliberately absent

There is no `problem.yaml`, acceptance policy, validator registry, lock,
semantic approval, preflight, activation, runtime result, closure, theorem
claim, `ClaimStatus`, or campaign profile here.  `campaign.blueprint.json` is
explicitly ineligible for execution and creates no core records.  The exact
directory inventory is frozen in `source.inventory.json`.
