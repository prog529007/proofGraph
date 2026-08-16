# Proposed validation boundary

The proposed evidence payload is one compound manifest with seven exact
internal byte roles, in this order:

1. canonical six-arm instance;
2. deterministic graph;
3. graceful-labeling CNF encoding manifest;
4. canonical DIMACS formula;
5. exact CaDiCaL competition result;
6. complete SAT model certificate;
7. exact graceful-labeling certificate.

Every role is bound by type, media type, profile, byte count, and SHA-256
digest.  The fixed CaDiCaL result is accepted only as producer provenance with
semantic exit code `10`.  It has no validation authority.

Future eligibility requires receipts for all of the following:

- the primary semantic route regenerates the instance, graph, and CNF; parses
  the exact result; verifies the complete SAT assignment; decodes the exact
  labels; and verifies gracefulness;
- an independently implemented semantic route repeats those obligations; and
- the pinned Lean build audits
  `ProofGraphSpiderPositive.cadicalDecodedS222222_exactPositive`, including
  the exact label identity, graceful semantics, and encoding satisfaction.

The local scope has cardinality one and binds the instance, graph, labeling
payload, and exact label sequence.  No result can widen it to another spider,
authorize negative evidence, or establish a universal claim.  This source-only
package issues none of the required receipts.
