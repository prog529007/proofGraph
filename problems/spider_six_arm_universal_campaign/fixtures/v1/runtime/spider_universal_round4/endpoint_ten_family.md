# Round 4 formal closure: the endpoint-ten graceful family

## Authority boundary

This is an additive mathematical and Lean formalization result.  It creates no
ProofGraph claim, status, validation, activation, closure, or authority record.
The theorems below are kernel checked, but remain non-authoritative research
artifacts until the campaign's independent review and promotion path accepts
them.

Neither new Lean module contains `sorry`, `admit`, a declaration of a new
logical constant, `unsafe`, or `native_decide`.  The finite cases use the
existing proved Boolean exact-range checker and ordinary kernel reduction.

## Frozen inputs

The formalization closes the exact premise left by the round-4 `Q(q)` module.
It read these retained inputs:

```text
runtime/spider_universal_round3/one_outlier_q_completion.md
  12,047 bytes
  sha256 9a639a0febf9eb7769322333b2a39e786ebea513d53f65969450619e402b97a8

runtime/spider_universal_round4/one_outlier_q_formal_promotion.md
  5,132 bytes
  sha256 d2c596e630ae5bcb9082c3983564b7a523469c5830ef94951de85be390456dce

spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/OneOutlierQ.lean
  34,513 bytes
  sha256 959ec5a66247253da1456eb2ab8b5d817c429b6198d36d3777e76c30a02de203

spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/OneOutlierQAudit.lean
  2,698 bytes
  sha256 bdd5b98f41ead9a9661cc5798cf7d7e96fe1a950cfd7277488364e5775fa0619
```

The exact target is the existing definition
`EndpointTenGracefulFamily`: for every natural `n >= 12`, there is a list that
starts at `10`, contains every label `0,...,n-1` exactly once, and has
consecutive absolute differences `1,...,n-1` exactly once.

## Primary-source verification

The cited primary source is Pavol Gvozdjak, *On the Oberwolfach Problem for
Cycles with Multiple Lengths*, PhD thesis, Simon Fraser University, 2004:

* repository record: <https://summit.sfu.ca/item/2738>;
* official scan:
  <https://summit.sfu.ca/_flysystem/fedora/sfu_migrate/2738/b35246704.pdf>;
* downloaded official PDF: 1,673,078 bytes, SHA-256
  `5b1dd2c2751aa54363835194a8faa345a27dbd1954cdb6d855991a0b182485cb`.

Lemma 2.2.1 on printed page 11 (PDF page 21) states that, for every `n` and
`m` with `1 <= m <= n`, the path on `n` vertices has a graceful labeling with
an endpoint assigned label `m`.  Taking `m=11`, subtracting one from all
labels, and orienting that endpoint first gives exactly the family required
here for `n >= 11`, hence in particular for the consumed range `n >= 12`.

The source proof is not imported as a logical premise.  Printed pages 11--19
define three invariant classes of partial path graphs, prove an extension
lemma through Tables 2.1--2.3 (with the finite gaps `6 <= t-s <= 8` described
as manually or computationally checkable), and apply that extension lemma to
the singleton vertex `m`.  Formalizing that full arbitrary-endpoint mechanism
would be much larger than the fixed-endpoint obligation.  The Lean module
therefore supplies an independent explicit fixed-10 construction instead.

As a methodological cross-check, Section 5 of Matt A. Ollis,
*Sequences in Dihedral Groups with Distinct Partial Products*, Australasian
Journal of Combinatorics 78(1) (2020), describes reversed-block Walecki
"twizzler" permutations:
<https://ajc.maths.uq.edu.au/pdf/78/ajc_v78_p035.pdf>.  The proof here uses a
fixed-width instance but proves every required identity directly in Lean.

## Constructive proof

### Finite bases

For `12 <= n <= 31`, `endpointTenBaseCertificate n` is a complete explicit
permutation.  All twenty rows are checked in the kernel for their first label,
label range, and difference range.

### Odd-block decomposition

For every `n >= 32`, set

```text
h = floor((n - 32) / 42)
r = 11 + ((n - 32) mod 42).
```

Lean proves both

```text
n = 42h + 21 + r
11 <= r <= 52.
```

Start with the ordinary Walecki permutation on `0,...,n-1`.  Reverse each of
its first `2h+1` consecutive blocks of length 21.  Rather than relying on that
description, the module defines the two alternating block formulas explicitly
and proves their identities.

The resulting prefix has `42h+21` entries and:

* begins at `10` and ends at `21h`;
* permutes the low labels `0,...,21h+10` and the high labels
  `n-21h-10,...,n-1`;
* has consecutive differences exactly `r+1,...,n-1`.

The repeated pair proof is inductive and unbounded.  It is not a bounded
computation over `h`.

### Bounded residual and join

For each `11 <= r <= 52`, `endpointTenResidualCertificate r` is an explicit
graceful permutation of `0,...,r-1` that begins at `r-11`.  All forty-two rows
are checked by ordinary kernel reduction.

Translate this residual by `21h+11` and append it to the prefix.  Its labels
are exactly the missing middle interval.  Its first translated value is

```text
(r - 11) + (21h + 11) = 21h + r,
```

so the join from the prefix endpoint `21h` has difference `r`.  Translation
preserves the residual internal differences `1,...,r-1`.  Thus the assembled
list contains every label `0,...,n-1`, starts at `10`, and has every difference
`1,...,n-1` exactly once.

## Kernel-checked theorem surface

The main module exports the representation layers and these closing theorems:

* `endpointTenAssemble_isGraceful`: the symbolic odd-block assembly for any
  exact decomposition and any residual satisfying the bounded interface;
* `endpointTenLength_decomposition` and
  `endpointTenResidualLength_bounds`: the quotient/remainder arithmetic;
* `endpointTenGracefulFamily_closed : EndpointTenGracefulFamily`;
* `endpointTen_oneOutlierQ_all`: unconditional `OneOutlierQ q` for every
  `q >= 7`;
* `endpointTen_all_s2223q_hubZero`: an unconditional hub-zero graceful
  certificate for `S(2,2,2,3,q)` for every `q >= 3`.

The last two results consume the already checked bridges from `OneOutlierQ`;
they do not restate or bypass those bridges.

## Exact proof boundary

This closes the whole `EndpointTenGracefulFamily` premise.  Consequently, the
one-outlier `Q(q)` route and the full `S(2,2,2,3,q)` hub-zero subfamily no
longer have an external mathematical premise in their Lean theorem types.

It does not prove an arbitrary prescribed-endpoint theorem, does not close the
separate `S(2,2,2,p,q)` route for `p >= 4`, and does not discharge the global
`FiveArmHubZeroPremise`.  The fixed-width algebra naturally suggests a later
generalization from endpoint `10` and block width `21` to endpoint `e` and
width `2e+1`; that possible reuse, including an endpoint-12 tail, is not
claimed by this module.

## Finite-certificate provenance

A transient independent depth-first search generated the bounded candidates.
It always fixes the requested first label and branches on unused differences
from largest to smallest; the Lean checkers, not the search success flag,
establish the retained facts.

```text
/tmp/endpoint_ten_search.cpp
  1,723 bytes
  sha256 25b3bc198a54031782a6f633365136c1effddb9f5dec988ef90f01d0c3337412

/tmp/endpoint_ten_search
  21,328 bytes
  sha256 3cf8133b472d66cdd63ebf68ec0d9f4c75990eb083c578c7c2ade48874291b95

/tmp/endpoint_ten_bases.txt
  1,715 bytes
  sha256 0bc96ee17faab0da2bea8caf87a2e627477e64428c8dba9beb5947d888d3ca6d

/tmp/endpoint_ten_suffixes.txt
  4,863 bytes
  sha256 017dd8e732e1e739b31418b7a6dfefc36c77394090cd53a4dcbb9cd666e77339
```

These `/tmp` objects are provenance only and are not repository dependencies.
Every finite list needed for replay is embedded in the Lean source.

## Source identities and audit

```text
spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointTenFamily.lean
  47,721 bytes
  sha256 f3c9d3f8c2d028926897e1403f6020646346dade10dcf441b5009f57599133ab

spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointTenFamilyAudit.lean
  2,154 bytes
  sha256 5c1f81634fa6d674260401328efefaeb00a416b6abf02aa46bfa67f5244e9882
```

The direct audit reports `[propext, Quot.sound]` for the two bounded
certificate-family theorems.  The symbolic assembly, closed endpoint family,
and downstream closure theorems report exactly
`[propext, Classical.choice, Quot.sound]`.  No `sorryAx` or project-specific
logical constant appears.

The following commands passed with Lean `v4.32.2` and the repository's pinned
local Lake dependencies:

```text
lake env lean -DwarningAsError=true \
  lean/ProofGraphSpiderUniversal/EndpointTenFamily.lean

lake build ProofGraphSpiderUniversal.EndpointTenFamily \
  ProofGraphSpiderUniversal.EndpointTenFamilyAudit

lake env lean -DwarningAsError=true \
  lean/ProofGraphSpiderUniversal/EndpointTenFamilyAudit.lean
```
