# Authority-inert formalization note: shifted three-equal-arm amalgamation

Status: provisional Lean artifact frozen for independent hostile review.  This
note, the Lean module, and its audit do not create a ProofGraph authority node,
do not change claim status, and do not close the universal five-arm premise or
the six-arm root.

Reviewed mathematical input context:

```
runtime/spider_universal_round18/shifted_equal_spider_amalgamation.md
bytes 11678
SHA-256 40f2111588d564b1dd2734f361306535dc238e8b36c04696094612d28aaa0708
```

The independent finite checker cited by that report was transient and is not
promoted here as formal evidence.

## Frozen Lean files

```
spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/
  ShiftedThreeEqualAmalgamation.lean
    bytes 38589
    SHA-256 93c8aeb2429e8f63438f4d929af036711f71d034043f1b4e890930a2a52666c5

  ShiftedThreeEqualAmalgamationAudit.lean
    bytes 3632
    SHA-256 059679a3f5d5612498e402b0df3ecd9184f6c94a6761beea867dc0d581a7d19d
```

These files are deliberately not imported by the shared umbrella and do not
modify the package README, campaign documents, tests, or runtime authority
state.

## Exact kernel-checked scope

### 1. Shifted three-equal-arm block

`ShiftedThreeEqualBlock n s` contains three arm lists, proves that each has
length `n`, proves that their flattened labels are exactly
`[s,3*n+s-1]`, and proves that their hub-rooted path differences are exactly
`[1,3*n]`.

The explicit constructor

```
shiftedThreeEqualBlock_of_endpoint
  (n s : Nat) (nPositive : 1 <= n) (sPositive : 1 <= s)
  (sAtMost : s <= n)
  (graceful : IsInteriorEndpointGracefulPermutation n (n-s) values) :
  ShiftedThreeEqualBlock n s
```

uses the three reviewed arms

```
alternatingShift s (s+2*n) values
values.map (fun value => value+(s+n))
alternatingShift (s+2*n) s values.
```

The Lean proof establishes the label partition and the internal-difference
partition symbolically.  In particular, the two outer copies turn every
original difference `d` into the pair `2*n-d, 2*n+d`; the middle copy retains
`d`; and the three hub edges supply `n,2*n,3*n`.

This is generic in `n`, `s`, and the supplied endpoint witness, but fixes the
number of equal arms to three.  It is not the report's arbitrary-`r`
odd/even theorem.

### 2. Depth-explicit alpha-gap bridge

`RootZeroAlphaTwoArmCarrier a b s` records two outward arm lists and all of:

- exact arm lengths;
- all core labels exactly `0,...,a+b`;
- low labels exactly `0,...,s-1` at the hub and depths `2,4,6,...`;
- high labels exactly `s,...,a+b` at depths `1,3,5,...`;
- every core edge crossing the cut `s-1`; and
- core differences exactly `1,...,a+b`.

The public accessors `oddDepthLabels` and `evenDepthLabels` make the convention
explicit: depth one from the hub is high and depth two is low.

`rootZeroAlphaTwoArm_amalgamate_shiftedThree` raises precisely the high side by
`3*n`, inserts a `ShiftedThreeEqualBlock n s`, and proves that the resulting
deterministic five-block certificate is `IsHubZeroGraceful` for the sorted
spider `S(a,b,n,n,n)`.  The bridge is conditional on the explicit carrier and
block data; it does not assert that such a carrier exists for arbitrary
`a,b,s`.

### 3. Unconditional diagonal family

`endpointTwoBaseCertificate` supplies checked bases for lengths `4,...,8`.
`endpointTwoGraceful_all` applies the existing `+5` interior-endpoint
recurrence to prove a graceful permutation beginning at `2` for every
`n>=4`.  Reflection gives endpoint `n-3`; the boundary `n=3` is the explicit
permutation `[0,2,1]`.

`diagonalP7Core` formalizes the root-zero alpha path with outward arms

```
[6,1,5] | [3,2,4].
```

Its low labels are `[0,1,2]`, its high labels are a permutation of
`[3,4,5,6]`, and its differences are `1,...,6`.

Consequently the theorem

```
diagonalThree_hubZero_all (n : Nat) (lower : 3 <= n) :
  exists certificate,
    IsHubZeroGraceful (diagonalThreeSpider n lower) certificate
```

is unconditional and kernel-checked for every `S(3,3,n,n,n)`, `n>=3`.

## Audit and negative probes

The audit checks every public declaration, instantiates the shifted block at
`n=5,s=3`, exercises the endpoint boundary `n=3` and a large value `n=100`,
and instantiates the diagonal theorem at `n=3` and `n=100`.

It also mutates `[6,1,5]` to `[1,6,5]`, a one-position parity swap.  Three
independent probes reject it:

1. the low depth-class Boolean exact-range check returns `false`;
2. the high depth-class Boolean exact-range check returns `false`; and
3. `AlphaAcrossCut 2 (0 :: [1,6,5])` is refuted.

`#print axioms` was run for the shifted constructor, its existence wrapper,
the amalgamation theorem, both endpoint-family theorems, and the diagonal
theorem.  Lean reports only its standard library foundations
`propext`, `Classical.choice`, and `Quot.sound`; the files declare no new
axioms.

Source hygiene found no occurrence of `sorry`, `admit`, `axiom`,
`native_decide`, or `unsafe` in either frozen Lean file.

## Reproducible verification

The workspace build passed:

```
cd spider_universal_lean_pack
lake build \
  ProofGraphSpiderUniversal.ShiftedThreeEqualAmalgamation \
  ProofGraphSpiderUniversal.ShiftedThreeEqualAmalgamationAudit
```

A cache-free verification also passed in an isolated temporary copy of
`spider_pack` and `spider_universal_lean_pack`, after moving both copied
`.lake/build` directories out of the copied packages.  The clean build rebuilt
all 25 required jobs and ended with `Build completed successfully (25 jobs)`.

Direct compilation of the main file and audit was additionally checked with
`-DwarningAsError=true` after the main object was built.

## Preservation boundary

This artifact does **not** formalize or claim:

- the shifted construction for arbitrary `r` or its odd/even coefficient
  partition;
- Cattell's arbitrary prescribed-endpoint theorem;
- Rosa's centered alpha-zero theorem;
- Panpa et al.'s exceptional `S(2,2,n)` alpha input;
- arbitrary-tree alpha-gap amalgamation;
- every `S(a,b,n,n,n)`; or
- the universal five-arm hub-zero premise, the universal six-arm theorem, a
  cofinite result, or an exhaustion result.

The strongest new unconditional family is exactly
`S(3,3,n,n,n)` for `n>=3`.  The generic new construction is exactly the
three-equal-arm shifted block conditional on a supplied endpoint witness.
