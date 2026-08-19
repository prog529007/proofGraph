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

## Portable historical replay fixtures

`fixtures/v1/` contains exact, non-authoritative historical worker outputs and
a deterministic archive of the reviewed round-eleven workspace.  The fixture
manifest binds every stored payload by byte size and SHA-256.  These auxiliary
files are intentionally outside `campaign.blueprint.json`'s authority-bearing
source inventory: staging or replaying them cannot activate a campaign,
validate evidence, or change claim status.

From a clean checkout, `make test` performs the bootstrap automatically before
test discovery.  To stage the legacy ignored paths, rebuild rounds one through
ten with their existing frozen runners, and safely install round eleven
without running the full test suite, use:

```console
make bootstrap-spider-universal-fixtures
```

Run that bootstrap before invoking the historical round, frontier, or Lean
tests directly, and before any direct universal-spider discovery/replay entry
point that consumes the legacy runtime paths.  The full `make check` target
and the ordinary `make test` target both run the bootstrap automatically.

The bootstrap performs no discovery search.  Round twelve is omitted unless
both external Shan--Zhong inputs are explicitly supplied:

```console
PYTHONPATH=src python3 -B tools/bootstrap_spider_universal_fixtures.py \
  --shan-zhong-pdf /path/to/five_arm_complement_shan_zhong_v2.pdf \
  --shan-zhong-text /path/to/five_arm_complement_shan_zhong_v2.txt
```

The PDF must be exactly 381,044 bytes with SHA-256
`ff93c4587735be31f7339e17b5c7472696b83ec1bf852c807ec07d7a376fe36f`.
The corresponding `pdftotext -layout` output must be exactly 48,543 bytes
with SHA-256
`6ac3cbbcc7eef724d2cdaa449aee01f49ff45553229a73c822d91a8f534bf06b`.
The historical round also requires a regular, non-symlink
`/usr/bin/pdftotext` whose `-layout` output exactly reproduces those bytes.
The tool verifies both files in place and never copies the PDF into the repository.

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
authority-bearing file inventory and the excluded non-authoritative fixture
directory are recorded separately in `source.inventory.json`.
