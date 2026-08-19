# Round 4 formal closure: the endpoint-twelve graceful family

Date: 2026-08-14 UTC

## Authority boundary

This is an additive mathematical and Lean formalization result.  It creates no
ProofGraph claim, status, validation, activation, closure, proof receipt, or
other authority record.  The theorems below are kernel checked, but remain
authority-inert research artifacts until a separate review and promotion path
accepts them.

Neither new Lean module contains `sorry`, `admit`, a declaration of a new
logical constant, `unsafe`, or `native_decide`.  Every finite row is checked
with the existing proved exact-range checker and ordinary kernel reduction.

## Frozen inputs

The exact premise and its downstream consumer are frozen in:

```text
spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ResidualCPQ.lean
  44,051 bytes
  sha256 af86a98d1ba6f1881c9277213526ac059b34c3a8d25990a956c13af44abdb745

runtime/spider_universal_round4/residual_cpq_formalization.md
  6,866 bytes
  sha256 f784c4852a92d25c87a7ed2d56bbbd1cec9bfcafd74d8430668ef70c340e4d12

runtime/spider_universal_round4/residual_cpq_p_ge_4.md
  14,378 bytes
  sha256 0c1ead576f49ca27fac050717518fe1dac099aed11f3811fb2834422f450a282
```

The independently reviewed fixed-width construction used as the algebraic
pattern was:

```text
spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointTenFamily.lean
  47,721 bytes
  sha256 f3c9d3f8c2d028926897e1403f6020646346dade10dcf441b5009f57599133ab

spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointTenFamilyAudit.lean
  2,154 bytes
  sha256 5c1f81634fa6d674260401328efefaeb00a416b6abf02aa46bfa67f5244e9882

runtime/spider_universal_round4/endpoint_ten_family.md
  8,557 bytes
  sha256 b54797af2c73a4e997d990f3932d478032f2caabdaa6ba2ce92514e6c275d504
```

The endpoint-ten theorem is not used as a logical premise.  The new module
imports only `ResidualCPQ` and reproves the endpoint-12 block algebra.

## Exact target

The frozen definition is:

```lean
def EndpointTwelveGracefulFamily : Prop :=
  forall n : Nat, 13 <= n ->
    exists values : List Nat,
      IsEndpointTwelveGracefulPermutation n values
```

Thus every consumed length `n >= 13` needs a list beginning at exactly `12`,
permuting `0,...,n-1`, whose consecutive absolute differences permute
`1,...,n-1`.

## Constructive proof

### Fixed-width blocks

Put `e=12` and `w=2e+1=25`.  For block index `b`, the even block is

```text
(25b+12, n-25b-12,
 25b+11, n-25b-11,
 ...,
 25b+1,  n-25b-1,
 25b).
```

The following odd block is

```text
(n-25b-25, 25b+24,
 n-25b-24, 25b+23,
 ...,
 n-25b-14, 25b+13,
 n-25b-13).
```

Lean proves each block has length 25.  It also proves, symbolically and for an
unbounded block index, the exact label intervals and internal difference
intervals.  An even/odd pair has length 50 and exactly 49 consecutive
differences.

### Odd prefix

For `h >= 0`, concatenate `h` even/odd pairs and one final even block.  The
resulting odd prefix has `50h+25` entries and:

* begins at `12` and ends at `25h`;
* permutes the low interval `0,...,25h+12` and the high interval
  `n-25h-12,...,n-1`;
* has consecutive differences exactly `n-50h-24,...,n-1`.

The repeated-pair results are inductive Lean theorems.  They are not bounded
tests over `h`.

### Decomposition and residual

For every `n >= 38`, define

```text
h = floor((n - 38) / 50)
r = 13 + ((n - 38) mod 50).
```

Lean proves

```text
n = 50h + 25 + r
13 <= r <= 62.
```

For every `13 <= r <= 62`, the module embeds a graceful residual permutation
`B` of `0,...,r-1` which starts at `r-13`.  Translate `B` by `25h+13` and
append it to the prefix.  Its labels fill the missing middle interval, and the
join is exactly

```text
|(25h) - ((r-13)+(25h+13))| = r.
```

The residual contributes internal differences `1,...,r-1`, while the prefix
contributes `r+1,...,n-1`.  Together with the join, the assembled permutation
has every difference `1,...,n-1` exactly once.

### Complete bounded ranges

The two finite tables are deliberately separate from the symbolic assembly:

* `endpointTwelveBaseCertificate` has 25 direct endpoint-12 witnesses for
  `13 <= n <= 37`;
* `endpointTwelveResidualCertificate` has 50 residual witnesses for
  `13 <= r <= 62`.

Their family theorems check the head, complete label range, and complete
difference range for every row by kernel reduction.  The search output is not
a premise of either theorem.

## Kernel-checked theorem surface

The principal exported theorems are:

```lean
endpointTwelveBaseCertificate_isGraceful
endpointTwelveResidualCertificate_isGraceful
endpointTwelvePairBlock_differences
endpointTwelvePairPrefix_differences
endpointTwelvePrefix_labels
endpointTwelvePrefix_differences
endpointTwelveAssemble_isGraceful
endpointTwelveLength_decomposition
endpointTwelveResidualLength_bounds

endpointTwelveGracefulFamily_closed : EndpointTwelveGracefulFamily

endpointTwelve_residualCPQ_four_all
    (q : Nat) (atLeastFour : 4 <= q) : ResidualCPQ 4 q

endpointTwelve_all_s2224q_hubZero
    (q : Nat) (atLeastFour : 4 <= q) :
    exists certificate,
      IsHubZeroGraceful (s2224q q atLeastFour) certificate
```

The two downstream corollaries consume the frozen bridges in `ResidualCPQ`;
they do not restate or bypass the exact `C(4,q)` predicate or graph semantics.

## The `q=29/30` seam

The audit keeps the downstream threshold explicit:

* `endpointTwelveAudit_q29_directBase` proves `ResidualCPQ 4 29` with
  `residualCPQ_four_through_twentyNine`, the last direct residual base;
* `endpointTwelveAudit_q30_symbolicTail` proves `ResidualCPQ 4 30` with
  `residualCPQ_four_of_endpointTwelve`, using the kernel-checked length-13
  endpoint-12 base as the first symbolic suffix.

This directly exercises the constructor handoff at the exact threshold where
the frozen downstream theorem changes branches.

## Mathematical provenance

The primary arbitrary-endpoint existence result remains Pavol Gvozdjak,
*On the Oberwolfach Problem for Cycles with Multiple Lengths*, PhD thesis,
Simon Fraser University, 2004, Lemma 2.2.1:

* repository record: <https://summit.sfu.ca/item/2738>;
* official scan:
  <https://summit.sfu.ca/_flysystem/fedora/sfu_migrate/2738/b35246704.pdf>.

That lemma states the stronger arbitrary-endpoint result and therefore
cross-checks the exact endpoint-12 family.  It is not imported into Lean.  The
module instead gives an explicit fixed-endpoint construction.

The reversed-block method is also consistent with the Walecki "twizzler"
description in Matt A. Ollis, *Sequences in Dihedral Groups with Distinct
Partial Products*, Australasian Journal of Combinatorics 78(1) (2020),
Section 5: <https://ajc.maths.uq.edu.au/pdf/78/ajc_v78_p035.pdf>.  All identities
consumed here are nevertheless proved directly in Lean.

## Finite-certificate provenance

A transient depth-first search generated the bounded candidates.  It fixes
the required first label and tries unused differences from largest to
smallest.  The executable and outputs are provenance only; every retained row
is embedded in the Lean source and kernel checked.

```text
/tmp/endpoint_twelve_search.cpp
  1,723 bytes
  sha256 7f075344a25526fae09a6796a6954ed763c26ff476225abd1e922c21b61c2259

/tmp/endpoint_twelve_search
  21,328 bytes
  sha256 eab69f4f0a9f0d53ca27edc4cf82f1a85e5462702f103cc29ad114a0e79a581f

/tmp/endpoint_twelve_bases.txt
  2,410 bytes
  sha256 d6ab489caa82d76ea7597e4508938571371e929f3984173f0f3e89df52382efe

/tmp/endpoint_twelve_residuals.txt
  6,706 bytes
  sha256 31d64cc540791ceeb1eef78a63733a4af93741cd2d4f0e1399805c9fa3628bd9
```

These `/tmp` files are not repository dependencies.

## Source identities and axiom audit

```text
spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointTwelveFamily.lean
  51,705 bytes
  sha256 2b92dd6e27b6ae93e4fb23fabcd1b6b10e11e413c76bb20098d0141f49859119

spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointTwelveFamilyAudit.lean
  2,118 bytes
  sha256 3b3c1c8679a691697230615b12b25d90a195f61f662aa95ca1659be8795532b3
```

The direct audit reports `[propext, Quot.sound]` for both finite-table family
theorems.  The symbolic assembly, closed family, threshold seam theorems, and
downstream corollaries report exactly
`[propext, Classical.choice, Quot.sound]`.  No `sorryAx` or project-specific
logical constant appears.

The following commands passed with Lean 4.32.2 and the repository's pinned
local Lake dependencies:

```text
lake env lean -DwarningAsError=true \
  lean/ProofGraphSpiderUniversal/EndpointTwelveFamily.lean

lake build ProofGraphSpiderUniversal.EndpointTwelveFamily \
  ProofGraphSpiderUniversal.EndpointTwelveFamilyAudit

lake env lean -DwarningAsError=true \
  lean/ProofGraphSpiderUniversal/EndpointTwelveFamilyAudit.lean
```

## Exact remaining boundary

This closes the complete endpoint-12 premise and therefore makes the entire
`C(4,q)` ray and `S(2,2,2,4,q)` hub-zero slice unconditional in Lean for every
`q >= 4`.  It does not close `ResidualCPQ p q` for arbitrary `p`, does not
prove the other still-open fixed-`p` rays, and does not discharge the global
`FiveArmHubZeroPremise`.  Even these closed theorem types remain non-authority
research results until ProofGraph promotion occurs.
