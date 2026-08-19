# Round-15 authority-inert obstruction: fixed-base alpha zippers cannot exhaust the `c>=4` terminal face

Date: 2026-08-15 UTC

## Authority boundary and exact outcome

This is a paper-level, authority-inert research report. It creates no
ProofGraph record, attempt, validation, activation, closure, or claim-status
update. It changes no retained typed frontier, Lean theorem, test, campaign,
or root claim.

```text
authority=false
claim_status=null
proofgraph_records=0
proofgraph_attempts=0
```

The target is the sorted terminal face

```text
S(3,3,c,d,e),                    4 <= c <= d <= e.       (1)
```

There are two exact results.

1. No finite union of fixed-base mixed-alpha zipper forests can be cofinite
   in (1). Every non-base descendant has a coordinate at least half its total,
   up to one constant depending only on the finitely many bases. Hence such a
   union misses every sufficiently large balanced profile
   `(3,3,n,n,n)`. This applies to arbitrary fixed bases and arbitrary fixed
   generator alphabets under the reviewed zipper update, not only to the four
   round-14 examples.
2. For the exact four round-14 forests, the constant improves to zero: every
   generated sorted profile obeys

   ```text
   e >= 3+3+c+d = c+d+6.                                (2)
   ```

   Equality occurs, so (2) is sharp. The forests therefore never enter the
   balanced cone `e<c+d+6`.

There is also a finite positive boundary improvement. The nine profiles at
`M=36` whose earlier TopFive searches timed out all have explicit hub-zero
graceful certificates below. Thus every one of the 274 profiles in (1) with
`M<=36` is now explicitly hub-zero positive: 237 inherited TopFive
certificates through `M=35`, 28 inherited TopFive certificates at `M=36`,
and the nine new hub-zero certificates. The existence of a TopFive cover for
those last nine remains unknown; no timeout is converted into a negative
claim.

These results do not close (1), its outer cone, its balanced cone, the full
terminal boundary, `FiveArmHubZeroPremise`, or the universal six-arm theorem.

## Frozen input and inherited recurrence

The exact reviewed input is

| artifact | bytes | SHA-256 |
|---|---:|---|
| `runtime/spider_universal_round14/terminal_a0a1_three_cge4_alpha_forests.md` | 21,491 | `3f2d6e6b87040cbf5b71fde08070478f3f991d39bf718ca1bb8c909c06ff7aef` |

That report proves four positive alpha TopFive forests and the complete
237-profile TopFive census through `M=35`. Nothing from its positive theorem
is repeated here except the recurrence metadata needed to prove a new
obstruction.

For a mixed-alpha state, raw block `i` has length `a_i`, positive seam `h_i`,
the total is `M=sum_i a_i`, the alpha cut is `k`, and `o` is the number of
odd arms. The reviewed one-block zipper at generator `i` is

```text
a_i' = a_i+2h_i,       a_j'=a_j              (j!=i),
h_i' = h_i,            h_j'=h_j+h_i          (j!=i),
k'   = k+h_i.                                           (3)
```

Every increment in (3) is even, so `o` is invariant. The alpha side count
forces

```text
2k=M-o.                                                 (4)
```

For every raw identity define the reviewed invariant

```text
delta_i = a_i+2h_i-2k.                                  (5)
```

Substitution in (3) proves that the ordered `delta` vector is invariant.

## The last-letter dominance identity

Fix one base `B` with base lengths `b_i`, base seams, cut, odd count `o`, and
any fixed allowed generator alphabet `I`. Consider a nonempty word and let
`i` be its last letter. Write `a_i` and `M` for the selected length and total
immediately before that last update. Equations (4)--(5) give

```text
2h_i = M-o+delta_i-a_i,
a_i' = M-o+delta_i.                                     (6)
```

The other four lengths do not change in the last step. If their sum is `S`,
then `S=M-a_i`, and therefore

```text
a_i' - S = a_i+delta_i-o.                               (7)
```

Lengths never decrease in a zipper forest, so `a_i>=b_i`. Put

```text
gamma_(B,i) = b_i+delta_i-o,
C_B = max(0, max_(i in I)(-gamma_(B,i))).               (8)
```

Equations (7)--(8) prove

```text
a_i' >= S-C_B.                                          (9)
```

If `N=a_i'+S` is the descendant total and `L` its largest coordinate, then

```text
L >= a_i' >= (N-C_B)/2.                                 (10)
```

This is a theorem about every word, not a density estimate from bounded
generation. It is invariant under sorting whole blocks because (10) refers
only to the total and maximum.

## Finite-carrier noncofiniteness theorem

Let `B_1,...,B_r` be any finite collection of fixed mixed-alpha bases, each
with any fixed generator alphabet, and put

```text
C=max_j C_(B_j).                                        (11)
```

Every non-base state in their union satisfies (10) with this common `C`.
There are only finitely many empty-word bases. Now take

```text
D_n=(3,3,n,n,n),                                        (12)
```

where `n` is larger than every coordinate of every base and `n>=5`. Its
total is `N=6+3n` and its maximum is `n`. If it were a non-base descendant,
(10) would imply

```text
n >= (6+3n-C)/2,
so n <= C-6.                                            (13)
```

Choosing also `n>C-6` contradicts (13). Infinitely many `n` satisfy these
finite lower bounds. Moreover every `D_n`, `n>=5`, satisfies the broad
residual inequalities and is not any Walecki A--E profile: the only Walecki
profile with first pair `(3,3)` is `(3,3,5,6,9)`, not (12). Therefore every
finite union of fixed-base forests using (3) misses an infinite exact
residual subfamily of (1). It cannot be cofinite there.

This theorem allows finitely many additional threshold bases in every parity
class. Consequently adding more isolated bases of the same kind cannot be an
exhaustion strategy. A successful finite-basis argument must use a different
recurrence whose descendants can cross (10), for example an operation that
changes several arms at once, or it must use carriers whose base data are not
fixed finitely.

## Exact specialization to the four reviewed forests

The four round-14 bases leave raw blocks zero and one at length three and use
generator alphabet `{2,3,4}`. Their invariant and allowed-coordinate lower
bounds in (8) are

| base | `delta` | `gamma_(B,2),gamma_(B,3),gamma_(B,4)` |
|---|---|---|
| `A2` | `(-5,-3,0,2,20)` | `(2,4,38)` |
| `A3` | `(-1,-3,4,2,17)` | `(5,3,39)` |
| `A4` | `(-1,1,4,-1,23)` | `(4,0,50)` |
| `A5` | `(3,-3,1,3,31)` | `(1,3,65)` |

Every displayed value is nonnegative, so (7) says that the last-selected arm
is at least the sum of the other four. It is therefore a largest arm. The
other four sorted lengths consist of the fixed pair `3,3` and the two
remaining variable lengths `c,d`, proving (2) for every nonempty word.

The four bases themselves have longest-versus-rest gaps

```text
A2: 20-14=6,   A3: 25-14=11,
A4: 31-15=16,  A5: 39-16=23,                            (14)
```

so (2) holds for the empty words too. It is sharp: from `A4`, choose raw
generator `3` once. Before the step that block has length five,
`delta_3=-1`, and `o=4`, so (7) is equality. Its raw output is
`(3,3,4,41,31)` and its sorted profile is

```text
(3,3,4,31,41),       41=3+3+4+31.                      (15)
```

Thus the exact geometric position of all four forests is

```text
T_2 union T_3 union T_4 union T_5
  subseteq { (3,3,c,d,e) : e>=c+d+6 }.                 (16)
```

This is a containment only. The round-14 metadata census already shows that
the forests do not cover the entire outer cone in (16). In fact, through
`M=36` their union contains exactly the `A2` empty-word base
`(3,3,4,4,20)`: the other base totals are `39,46,55`, while any nonempty
`A2` word adds at least `2*14=28` vertices to its total 34.

## Nine explicit hub-zero certificates at `M=36`

The round-14 probe has 37 profiles at total 36. It found TopFive covers for
28 and timed out on the following nine. Here each new row has the form

```text
profile:0|block_0|block_1|block_2|block_3|block_4.
```

The leading zero is the common hub. The block lengths are the requested
profile, their concatenated labels are exactly `1,...,36`, and their hub and
internal-edge differences are exactly `1,...,36`.

```text
3,3,4,4,22:0|36,1,35|33,2,34|30,3,32,4|26,5,29,6|25,7,27,8,24,9,31,14,28,15,23,11,22,12,21,16,20,18,19,13,10,17
3,3,4,5,21:0|36,1,35|33,2,34|30,3,32,4|26,5,29,6,31|22,7,27,8,25,9,23,10,28,16,24,13,20,11,21,15,12,17,19,18,14
3,3,4,6,20:0|36,1,35|33,2,34|30,3,32,4|26,5,29,6,31,9|20,7,25,8,27,11,23,12,22,13,28,14,21,17,19,16,15,10,18,24
3,3,4,7,19:0|36,1,35|33,2,34|30,3,32,4|26,5,29,6,31,9,28|20,7,25,8,24,10,22,11,21,12,27,19,13,18,14,17,15,16,23
3,3,4,8,18:0|36,1,35|33,2,34|30,3,32,4|26,5,29,6,31,9,28,8|18,7,24,10,25,12,22,13,21,14,20,15,17,16,19,23,11,27
3,3,5,5,20:0|36,1,35|33,2,34|30,3,32,4,29|26,5,28,6,25|24,7,27,9,23,8,21,10,22,12,20,11,18,14,19,13,16,17,15,31
3,3,5,6,19:0|36,1,35|33,2,34|30,3,32,4,29|26,5,28,6,25,7|24,8,23,9,22,10,27,16,21,31,11,20,12,19,13,14,18,15,17
3,3,5,7,18:0|36,1,35|33,2,34|30,3,32,4,29|26,5,28,6,25,7,31|20,8,24,9,23,10,27,16,22,12,21,13,18,11,15,14,17,19
3,3,6,6,18:0|36,1,35|33,2,34|30,3,32,4,29,5|26,6,28,7,25,8|23,9,24,11,27,15,22,12,31,20,14,19,10,13,21,17,18,16
```

Sort these nine rows numerically by profile, join them by one LF with no
terminal LF, and encode as ASCII. The exact stream identity is

```text
bytes=1007
sha256=ecf9a8cf6e81882590585c736c577f918fb551f3094f16ab649f509ce3a630cf.
                                                                    (17)
```

The nine explicit rows close only their hub-zero existence questions. Their
heads are not the consecutive top-five set `{32,33,34,35,36}`, so these
particular certificates are not TopFive. This says nothing about whether
different TopFive certificates exist.

For additional calibration, the four timeout profiles with two odd arms,

```text
(3,3,4,4,22), (3,3,4,6,20),
(3,3,4,8,18), (3,3,6,6,18),                            (18)
```

meet the necessary alpha threshold `M>=34`. Fresh 30-second alpha searches
entered respectively `64,618,496`, `65,536,000`, `66,912,256`, and
`66,650,112` nodes and all timed out. They remain alpha-unknown. The other
five timeout profiles have four odd arms, so the exact signed-leaf bound
`M>=46` rules out alpha covers at total 36, but not non-alpha TopFive covers
or hub-zero certificates. No search result in this paragraph is used as a
negative theorem.

## Reproduction and independent checks

The nine witnesses were produced by the older hub-zero LDF discovery solver
and then checked independently from their displayed blocks. One deterministic
single-thread run entered only 758 search nodes across all nine profiles;
that low count is discovery telemetry, not the proof. The proof is the finite
label-and-difference verification of the rows above.

The standalone checker also regenerated every word through depth seven in
the four forests: 13,120 raw states in total. At every step it recomputed
`delta`, checked identity (7), and checked (2) after sorting. It independently
checked every displayed `M=36` certificate and reproduced (17). Its output was

```text
PASS
m36_certificates=9
m36_stream_bytes=1007
m36_stream_sha256=ecf9a8cf6e81882590585c736c577f918fb551f3094f16ab649f509ce3a630cf
forest_states_checked=13120
A2 delta=[-5, -3, 0, 2, 20] allowed_gamma=[2, 4, 38]
A3 delta=[-1, -3, 4, 2, 17] allowed_gamma=[5, 3, 39]
A4 delta=[-1, 1, 4, -1, 23] allowed_gamma=[4, 0, 50]
A5 delta=[3, -3, 1, 3, 31] allowed_gamma=[1, 3, 65]
```

Exact transient identities were

```text
/tmp/check_terminal_cge4_finite_carrier.py
  bytes=5,016
  sha256=8e1b6428e3649dcb706e37c73390e7de94275a285b1205ff9aa4bd4669c3d0cf
/tmp/five_arm_ldf_source.cpp
  bytes=45,839
  sha256=ae05a72014510e0c90fdfca0d05709b7ecad9ccd3133c238b44de7a730230f48
/tmp/five_arm_ldf
  bytes=123,808
  sha256=3c953d6c32c469a04b1f66fcf7fef1b3fbac1d2de0e4abac3679b38550b34ccb
/tmp/alpha_threshold_search.cpp
  bytes=5,870
  sha256=6252c5d094119abf85c2c503b14b55fe30a08d86ba01b654984ae66e0028b82d
/tmp/alpha_threshold_search
  bytes=48,792
  sha256=7ebb91302dc3632dba4eba468109199d21cd26fa6d8bce876c4f45527349633d
```

The checker used Python `3.14.4`. The LDF producer was compiled with
`g++ 15.2.0 -O3 -std=c++17 -pthread`; the alpha probe used
`g++ 15.2.0 -O3 -std=c++20`. The host was Linux
`7.0.0-15-generic x86_64`. None is a repository dependency.

## Exact nonclaims and narrowed next target

1. The finite-carrier theorem concerns the exact mixed-alpha update (3). It
   does not rule out a multi-arm recurrence, complement refresh away from
   this terminal face, a finite-crack construction, or a non-alpha hub-zero
   normal form.
2. Containment (16) does not prove every profile in its outer cone positive.
   The four forests are sparse even there.
3. The balanced cone `e<c+d+6` is not proved negative or unresolved profile
   by profile. It is only outside these four exact forests and, eventually
   along (12), outside every finite union of fixed-base forests using (3).
4. The 274-profile theorem stops at `M=36`. It is finite witness coverage,
   not an induction and not a cofinite theorem.
5. Every reported timeout is unknown. No timeout is an `UNSAT` result, a
   nongracefulness witness, or ProofGraph negative authority.
6. No retained typed frontier is revised. The latest retained round-nine
   frontier and the universal root remain open.

The sharp successor criterion is now structural. Another finite list of
one-block alpha bases cannot work. A viable exhaustion carrier must produce
profiles with

```text
max(a) < (sum(a)-C)/2
```

for arbitrarily large totals and one fixed `C`; equivalently it must penetrate
an unbounded balanced cone. A simultaneous multi-arm extension or a
four-arm-core/long-tail bridge with a genuine inverse normal form would pass
that test. The diagonal ray `(3,3,n,n,n)` is the smallest exact falsification
family for any proposed replacement.
