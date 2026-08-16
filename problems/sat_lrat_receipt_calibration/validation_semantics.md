# Validation semantics

The sole admissible evidence payload is the PHP(5,4)-specific compound. Its
four internal roles are bound by exact byte count and SHA-256:

| Role | Bytes | SHA-256 |
| --- | ---: | --- |
| formula | 437 | `6dcaae62ca4bca5ec55200900c00656f826fd8bcb265f9d9feb417a5b93c319a` |
| solver result | 16 | `bde6e1eede96772c07c8ce29fd18088863815bd043aa59a06f11f5838cf8a162` |
| native LRAT | 1807 | `48af7ef8461ac63263c9d99a561b40428349890f6bd7dd3f21e8d061faa8aa72` |
| normalized LRAT | 1800 | `38cf4cfafe7e4e93970566711bb60154c95bbec746903c47f1eac5d7452df534` |

The canonical DIMACS renderer emits `p cnf 20 45` followed by:

1. for each hole `h=0..3`, and each pigeon pair `p<q` in lexicographic order,
   clause `-x(p,h) -x(q,h) 0`; then
2. for each pigeon `p=0..4`, clause
   `x(p,3) x(p,2) x(p,1) x(p,0) 0`.

The standalone C route must consume the exact formula and normalized proof and
return its exact one-line `conformant` JSON with exit 0. The intended dynamic
Lean route declares those same exact bytes as `ByteArray` values and asks the
kernel-backed checker to prove that `ProofGraphSatLRAT.acceptedCnf` returns an
UNSAT CNF. That generated Lean source has not completed a bounded local kernel
compile, so it is a source contract only. Neither route is an eligible
validator until a future offline runner binds the execution into ProofGraph
records.

The CaDiCaL result, native proof, local binary identity, and normalization
facts explain candidate provenance only. They never substitute for either
validation route and never independently authorize negative evidence.
