# PHP(5,4) SAT/LRAT receipt calibration

Status: **SOURCE-ONLY PREAPPROVAL; INELIGIBLE**.

This package is the smallest isolated source/domain foundation for exercising
future ProofGraph validation receipts over the exact five-pigeons/four-holes
fixture already pinned in `sat_cadical`. It intentionally has no generated
`problem.yaml`, acceptance policy, validator registry, implementation lock,
reproduction lock, toolchain lock, semantic approval, campaign activation,
claim, evidence edge, or closure. It therefore cannot be loaded as an eligible
campaign package and cannot close anything.

The domain registry contains exactly one problem-specific kind:

```text
proofgraph.satcalibration/PHP54UnsatCompoundEvidence@1
```

The formula, CaDiCaL result, native LRAT proof, and normalized LRAT proof are
four internal roles of that compound payload. They are not registered artifact
kinds and must never independently support a claim. The compound payload also
records `proofgraph_authorized=false`, `claim_established=false`, and
`receipt_status=not-issued-preapproval`.

## Exact source semantics

Variables use the mapping `x(p,h) = 4*p+h+1` for pigeons `p=0..4` and holes
`h=0..3`. The canonical formula has 20 variables and 45 clauses: first the 40
pairwise clauses forbidding two pigeons in one hole, in hole/first-pigeon/
second-pigeon order, then five reverse-hole-order clauses requiring each
pigeon to occupy at least one hole. The target says this exact canonical CNF is
unsatisfiable. It is equivalent to the finite pigeonhole statement that no
function from five pigeons to four holes is injective.

The source snapshot, closed JSON schema, executable semantic model, and
positive/negative sanity cases live in this directory. The semantic model
regenerates the exact formula and exhaustively checks all `4^5 = 1024`
assignments; this is semantic calibration, not a ProofGraph receipt.

## Local validation sources

`proofgraph_sat_receipt.validation` can:

- bind the four exact fixture byte strings into the compound payload;
- replay CaDiCaL's exit-20/native-proof/normalizer chain as explicitly
  non-authoritative producer provenance;
- bind the exact output of the locked standalone C checker; and
- render a Lean source declaration containing the exact formula/proof bytes and
  an intended strict-plus-kernel LRAT theorem, together with a fail-closed
  binder for the future exact theorem-type/axiom verifier protocol.

Even successful C and Lean binders return `execution_receipt_issued=false` and
`proofgraph_authorized=false`. They do not manufacture receipts from ambient
subprocess results. CaDiCaL's local build/run and the deletion-only normalizer
remain producer provenance only.

The generated PHP(5,4) Lean source is currently **unexecuted source**, not Lean
validation evidence. A local kernel compilation probe did not finish within a
prompt bounded run, so no compiler output, theorem audit, validation receipt,
or successful-build claim is retained. The source must not be weakened with a
compiler-trusting shortcut to manufacture that result.

## Remaining gates

Before locks can honestly be generated, an offline runner/verifier must issue
and independently replay exact execution records for the C and dynamic Lean
stages. That requires immutable input materialization, pinned executable and
toolchain closure, fixed argv/environment, network-disabled resource-bounded
execution, exact stdout/stderr/exit bindings, and package-level validator
records. Only after those components exist should policy/registry/reproduction
locks be generated and reviewed. Semantic approval and activation would still
be separate later decisions.
