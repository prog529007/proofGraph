# Round-16 authority-inert obstruction: seam drift on direct balanced-diagonal alpha-gap orbits and retained-tail reflection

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
lean_theorems=0
```

The target is the balanced part of the sorted terminal face

```text
S(3,3,c,d,e),                    4 <= c <= d <= e,       (1)
```

which the reviewed finite collection of one-block alpha zipper forests does
not enter. The exact diagonal falsification family is

```text
D_n=(3,3,n,n,n),                              n >= 5.    (2)
```

Two exact negative results constrain two natural replacements for those
forests.

1. In the simultaneous alpha-gap class defined below, appending even tails
   to `r` same-oriented arms forces their seam sum to increase by
   `(r-1)s`, where the inserted gap has `s` new low and `s` new high labels.
   On (2), a step `D_n -> D_(n+2m)` consequently has half-gap `s=3m` and
   forces `H'=H+6m`. For an orbit in which every operation is another direct
   diagonal step of this form, endpoint capacity makes successive widths at
   least `3,9,27,...`. No finite alphabet of bounded widths can sustain an
   infinite such every-step diagonal-to-diagonal orbit.
2. In the global-reflection class defined below, reflecting all old labels,
   prepending five new TopFive roots, and retaining appended low tails on `p`
   selected paths can be exact only if the selected old endpoint labels sum
   to ten. Repeating on the same selected paths forces
   `1+...+p=10`, hence `p=4`. Thus the reviewed four-path complement refresh
   is the unique repeatable member of this retained-tail template; merely
   retargeting it cannot give a same-three-path recurrence on the balanced
   arms.

These are obstruction theorems about the two exact modeled gadget classes.
They do not prove any spider nongraceful, do not prove (2) unresolved, and do
not rule out an unbounded-width macro, a seam reset or relabeling operation,
a direct non-alpha construction, or any recurrence outside these classes.

## Frozen inputs and exact residual

| artifact | bytes | SHA-256 |
|---|---:|---|
| `runtime/spider_universal_round15/terminal_cge4_finite_carrier_obstruction.md` | 14,010 | `fdd0dbf2edf35d294c610286e4f7d6500b84b44360592cb4475cdfccacb453f3` |
| `runtime/spider_universal_round7/topfive_structural_attack.md` | 18,206 | `803b6e0f071b4ac1127f8be0a47924f147f561d615b7bceaa7cbbd40bd0f06f3` |

The retained broad residual consists of sorted five-arm profiles with every
arm at least two, satisfying

```text
a_2 >= 3,                 a_4 >= a_0+2,                 (3)
```

after removing the five exact Walecki families

```text
A ((q+1)/2,q,q,q,q),       odd q>=5,
B ((q+1)/2,q,q,2q,3q),     odd q>=3,
C (q,q,(3q+1)/2,2q,3q),   odd q>=3,
D ((q+1)/2,q,q,2q,4q),     odd q>=3,
E (q,(3q+1)/2,2q,3q,3q),  odd q>=3.                    (4)
```

Every (2) satisfies (3). The only profile in (4) whose first pair is
`(3,3)` is the `C` instance

```text
(3,3,5,6,9),                                              (5)
```

which is never `(3,3,n,n,n)`. Hence every `D_n`, `n>=5`, lies in the exact
broad residual. The round-15 theorem proves that every finite union of
fixed-base one-block mixed-alpha zipper forests misses all sufficiently large
members of (2). The present report tests two broader multi-arm responses; it
does not revise the residual or promote a new frontier.

## Exact simultaneous alpha-gap class

Start with an alpha TopFive path cover at total `M` and reviewed cut `k`.
All old internal edges cross the cut. Fix a positive integer `s` and perform
the following exact operation.

1. Keep old low labels `1,...,k` fixed, shift old high labels
   `k+1,...,M` upward by `2s`, and use new cut `k+s`.
2. The gap labels are therefore

   ```text
   new low:  k+1,...,k+s,
   new high: k+s+1,...,k+2s.                            (6)
   ```

3. Preserve every old block in order. Choose `1<=r<=5` old leaves that lie
   on the same side of the cut. Append a positive even alternating tail to
   each selected leaf, using every label in (6) exactly once across the `r`
   tails. Thus `s>=r`, and every selected leaf keeps its low/high orientation.
4. Require the output to be alpha TopFive at cut `k+s`. Equivalently for the
   new part, its `2s` tail edges have differences exactly `1,...,2s`.

The last equivalence follows directly from the old cover. Every old internal
difference grows by `2s`, because its high endpoint shifts and its low
endpoint does not. Hence the old internal differences become

```text
2s+1,...,M+2s-5,                                        (7)
```

while the shifted roots are the new top five labels. The only missing
internal differences are `1,...,2s`.

This class allows arbitrary positive even tail lengths, arbitrary orders of
the fresh labels, and either common leaf orientation. It is much broader than
using one fixed simultaneous crack. It does not allow rebuilding old blocks,
odd tails, a new global relabeling, or a seam-resetting splice; those are
explicitly outside the theorem.

## Seam-sum theorem

Normalize labels relative to the old cut. Write the fresh low labels as
`y=1,...,s` and fresh high labels as `s+x`, `x=1,...,s`. Suppose selected
tail `i` uses `m_i` fresh lows and `m_i` fresh highs. Its input and output
positive seams are `h_i` and `h_i'`.

For a low-oriented tail, the old endpoint is `1-h_i`, the tail starts high,
and its final low label is `s+1-h_i'`. For a high-oriented tail, the shifted
old endpoint is `h_i+2s`, the tail starts low, and its final high label is
`s+h_i'`. Summing high-minus-low incidences along either alternating path
gives the same formula

```text
E_i = 2m_i s+s+h_i-h_i' + 2(X_i-Y_i),                  (8)
```

where `X_i` and `Y_i` are the sums of its fresh high and low indices.
Across all selected tails,

```text
sum_i m_i=s,
sum_i X_i=sum_i Y_i=1+...+s.                            (9)
```

Put `H=sum_i h_i` and `H'=sum_i h_i'`. Equations (8)--(9) prove that the
sum of all fresh edge differences is

```text
2s^2+rs+H-H'.                                          (10)
```

But exact TopFive coverage requires those differences to be `1,...,2s`,
whose sum is `s(2s+1)=2s^2+s`. Therefore

```text
H'-H=(r-1)s.                                            (11)
```

This identity is independent of fresh-label order, the distribution of even
tail lengths, and whether the common orientation is low or high. At `r=1`,
(11) recovers seam preservation in the reviewed one-block zipper. For every
`r>=2`, simultaneous filling creates unavoidable positive seam drift.

Because each output endpoint is a fresh label, every output seam lies in
`{1,...,s}`. Same-oriented endpoints are distinct, so their seams are
distinct and

```text
H' <= s+(s-1)+...+(s-r+1)
   = rs-r(r-1)/2.                                      (12)
```

Equations (11)--(12) are the exact obstruction. No probabilistic or bounded
search premise is used.

## Balanced-diagonal corollary and exponential width growth

In the reviewed alpha setting, if `o` is the number of odd arms then the cut
is `k=(M-o)/2`. Since every scoped five-arm profile has `M>=10`, this gives
`k<=M/2<M-4`; all five TopFive roots lie on the high side. Leaf side is
therefore determined by arm-length parity. The three equal long arms of
`D_n` have the same leaf orientation. To map

```text
D_n -> D_(n+2m)                                        (13)
```

inside the class above, each long arm receives `2m` fresh vertices. Thus
`r=3`, the total fresh count is `6m=2s`, and `s=3m`. Equations (11)--(12)
specialize to

```text
H'=H+6m,                    H'<=9m-3.                   (14)
```

The input seams are three distinct positive integers, so `H>=1+2+3=6`.
Consequently even one step requires

```text
m >= (H+3)/3 >= 3.                                     (15)
```

For a sequence in which every operation is a direct diagonal step (13), with
widths `m_1,m_2,...`, let
`S_j=m_1+...+m_j` and let `H_0` be the base seam sum. Before step `j`, (11)
has accumulated

```text
H_(j-1)=H_0+6S_(j-1).                                  (16)
```

Using (14) on step `j` gives

```text
m_j >= 2S_(j-1)+(H_0+3)/3
    >= 2S_(j-1)+3.                                     (17)
```

Induction yields the universal arithmetic lower bounds

```text
m_j >= 3^j,
S_j >= (3^(j+1)-3)/2.                                  (18)
```

At the extremal initial seam set `{1,2,3}`, saturating every endpoint bound
would produce the arithmetic width sequence

```text
3,9,27,81,243,...                                      (19)
```

and output seam sums `24,78,240,726,2184,...`. This equality sequence is a
calibration of the obstruction, not an existence claim for corresponding
tail gadgets. In particular:

* one fixed width cannot be applied twice;
* if a finite gadget alphabet has maximum width `B`, an every-step direct
  diagonal orbit has depth at most `floor(log_3 B)`;
* no finite bounded-width alphabet can therefore sustain an infinite direct
  orbit all of whose operations are `D_n -> D_(n+2m_j)`.

This conclusion does not cover a construction that leaves the diagonal,
changes the selected seam subset or orientations, and later re-enters it. It
also does not rule out a construction quantified by an unbounded width. For a
direct every-step diagonal orbit, it shows exactly why the macro must be
genuinely target-sized, or else must reset the seam data between steps.

## Exact retained-tail global-reflection class

The second modeled response generalizes the reviewed complement refresh.
Start with any TopFive cover at total `M`. Fix `1<=p<=5`, put

```text
N=M+p+5,
phi_p(x)=M+p+1-x.                                      (20)
```

Reflect all old labels through (20), so they occupy
`{p+1,...,M+p}` and old differences are unchanged. Prepend the five new
TopFive roots `N-4,...,N` to the five reflected blocks, allowing an arbitrary
permutation of their pairing with the reflected old roots. Finally append
the `p` new low labels `1,...,p`, one each to `p` selected reflected old
endpoints. This adds two vertices to each selected path and one to each
unselected path.

For a repeatable retained-tail refresh, the same selected path identities are
used next time, and their newly appended low labels remain their endpoints.
The round-seven complement refresh is the `p=4` instance. The class here
allows arbitrary root pairing and arbitrary pairing of selected endpoints
with the new low labels, so the obstruction does not depend on the reviewed
same-block order.

## Reflection endpoint-sum theorem

Index old roots as `M-4+i`, new roots as `M+p+1+j`, and let `pi` be any
permutation of `0,...,4`. The reflected old roots are `p+5-i`. The five new
head differences are therefore

```text
M-4+j+pi(j),                 j=0,...,4.                 (21)
```

Their sum is independent of `pi`:

```text
5(M-4)+(0+...+4)+(0+...+4)=5M.                         (22)
```

Let the selected old endpoint labels be `x_1,...,x_p`, paired in any order
with new low labels `1,...,p`. Their tail differences sum to

```text
pM + p(p+1)/2 - sum_i x_i.                             (23)
```

The transformed old edges already supply `1,...,M-5`. Exact TopFive coverage
therefore requires the `p+5` new edges to supply precisely

```text
M-4,...,M+p.                                           (24)
```

The sum of (24), minus the head sum (22), is

```text
pM + (p+5)(p-4)/2.                                     (25)
```

Equating (23) and (25) cancels every term depending on `M` and `p`, leaving

```text
sum_i x_i=10.                                          (26)
```

Thus every exact step in this global-reflection class requires selected old
endpoint sum ten. After one retained-tail step, the same selected paths end
at `1,...,p`. A second step on those paths can satisfy (26) only if

```text
1+...+p=p(p+1)/2=10,
so p=4.                                                (27)
```

The result is sharp. At `p=4`, identity root pairing and old endpoints
`1,2,3,4` give new head differences

```text
M-4,M-2,M,M+2,M+4
```

and tail differences

```text
M+3,M+1,M-1,M-3,
```

whose union is (24). This is exactly the reviewed repeatable complement
refresh.

At `p=3`, one-step new-edge arithmetic can still be exact. For example take

```text
pi=(0,1,3,4,2),
(x_1,x_2,x_3)=(6,3,1).                                 (28)
```

The normalized head offsets from `M-4` are `{0,2,5,7,6}`, and the tail
offsets are `{1,3,4}`, partitioning `0,...,7`. This is only a local arithmetic
calibration, not a full predecessor certificate. Its retained output
endpoints are `{1,2,3}`, whose sum is six, so the same three paths cannot
support a second exact step. Moreover one `p=3` reflection step changes path
lengths by `+2` on the selected three and `+1` on the other two; it does not
preserve the exact diagonal (2).

## Independent reproduction and hostile checks

The standalone checker was written independently from the report formulas.
It performed the following checks.

1. It reproduced the frozen round-15 digest and checked every `D_n` for
   `5<=n<=10000` against (3)--(5), 9,996 rows.
2. It instantiated (8) on 6,120 deterministic fresh-label partitions,
   compositions, and mixed orientation choices through `s=9`. It separately
   reconstructed the exact reviewed `r=1` zipper differences `1,...,2s` in
   both orientations for every `1<=s<=30`.
3. It replayed the extremal every-step direct diagonal recurrence through
   seven steps,
   reproducing widths `3,9,27,81,243,729,2187`, and exhaustively rejected a
   second use of every fixed width `1<=m<200` for every `6<=H_0<500` whenever
   the first use met the endpoint bound.
4. It checked the head sum (22) for all 120 root permutations, totals
   `M=10,31,97`, and the algebraic stress range `p=1,...,8` (the physical
   five-path class has `p<=5`): 2,880 pairings. It reconstructed the exact
   `p=4` difference interval and the one-step `p=3` calibration (28).
5. Three mutations were required to fail: a changed seam-sum coefficient, a
   cyclic root pairing in the `p=4` calibration, and replacement of selected
   endpoint four by five.

Its exact output was

```text
PASS
prior_sha256=fdd0dbf2edf35d294c610286e4f7d6500b84b44360592cb4475cdfccacb453f3
diagonal_residual_rows_checked=9996
fresh_tail_identity_samples=6120
minimal_diagonal_widths=3,9,27,81,243,729,2187
minimal_diagonal_output_seams=24,78,240,726,2184,6558,19680
reflection_head_permutations_checked=2880
repeatable_retained_tail_p=4
p3_one_step_pi=0,1,3,4,2
p3_one_step_old_endpoints=6,3,1
mutations_rejected=3
```

Exact transient identity and environment were

```text
/tmp/check_balanced_cross_cone_obstruction.py
  bytes=9,483
  sha256=c85f69ce4c8776156cda52323858724397ff575f1cd586f4b33803c46aa72df8
Python 3.14.4
Linux 7.0.0-15-generic x86_64
```

The checker is not a repository dependency and creates no authority.

## Exact nonclaims and narrowed successor criterion

1. Neither obstruction is a nongracefulness theorem. No `D_n`, face profile,
   residual profile, or spider is proved negative.
2. The simultaneous-gap theorem applies only to the exact alpha operation
   that shifts old highs by `2s`, preserves old block orders, and partitions
   the gap into even alternating tails on same-oriented leaves. It does not
   apply to odd tails, rebuilt cores, complementing, endpoint exchanges, or
   non-alpha hub-zero normal forms.
3. The global-reflection theorem applies only to (20), five prepended
   TopFive roots, `p` appended low labels, and retained selected tails. A
   different affine map, more than one rebuilt layer, changing selected path
   identities, or an intervening reset is outside it.
4. Equation (26) is necessary, not sufficient. Calibration (28) proves only
   that the one-step new-edge difference arithmetic is sharp; it is not a
   full TopFive cover or a new positive family.
5. No alpha TopFive cover of every `D_n` is asserted. The diagonal corollary
   is conditional on an input in the modeled alpha class. Non-alpha
   certificates are unaffected.
6. Equations (16)--(18) quantify only over orbits in which every operation is
   a direct `D_n -> D_(n+2m_j)` step with `r=3` and `s=3m_j`. They make no
   claim about off-diagonal excursions, changed selected arms or orientations,
   or later re-entry into (2).
7. No Lean file formalizes (11), (18), or (26). These are checked paper
   theorems, not kernel theorems, retained frontier closures, or a discharge
   of `FiveArmHubZeroPremise`.
8. The sorted terminal face (1), the broad residual, the universal six-arm
   theorem, and the root claim all remain open.

The following non-exhaustive list records positive mechanisms left open by the
two obstruction theorems.  In particular, a construction intended to penetrate
an unbounded balanced cone may:

```text
* use a genuinely unbounded, target-sized multi-arm macro;
* reset or transport seam data instead of retaining it;
* rebuild or relabel an old core rather than only fill one alpha gap;
* use a non-alpha hub-zero normal form outside both modeled classes.
* leave the diagonal through changed selected subsets or orientations and later
  re-enter it, rather than making a direct diagonal-preserving step every time.
```

Another finite alphabet of bounded simultaneous cracks cannot sustain an
infinite direct every-step diagonal orbit in the modeled alpha-gap class. A
three-tail retargeting of the existing retained-tail reflection likewise
cannot repeat on the same three path identities. Constructions that leave and
later re-enter the diagonal remain outside both conclusions.
