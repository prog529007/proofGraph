# Round-5 untrusted discovery node: the five-arm core frontier

Date: 2026-08-14 UTC

## Authority boundary

This is free-form mathematical discovery output.  It is not a Lean theorem, a
ProofGraph evidence or validation receipt, an activation, a closure, or a claim
status update.  Nothing here proves `FiveArmHubZeroPremise` or the universal
six-arm root.  The one durable output of this worker is this Markdown report.
All search programs, binaries, and logs named below were transient files under
`/tmp`; no undisplayed witness corpus is being presented as authority.

There are two proof-level results in this report:

1. an exact stronger normal form reducing the residual five-arm question to a
   rooted five-path cover; and
2. a classification showing that, on the exact literature-complement region
   `R0`, the already formalized Walecki families A--E exhaust *all* four-cut
   invariant sets for that Walecki template.

Neither result proves that the rooted path cover always exists.  A complete
bounded search found it for every one of the 982 exact residual profiles through
30 edges, but bounded positive search is not a quantified construction.

## Exact route and frozen inputs

The inherited object is route index 4 (zero based), identifier

```text
five-arm-literature-complement
```

from the round-two routing plan.  These identities were recomputed before the
set subtraction or search:

```text
runtime/spider_universal_second_campaign/frontier.routing.json
  9,565 bytes
  sha256 5708d4593a1957e16232681e3df1cae5710b1973c50f048baafac88b58feec1f

selected route, canonical JSON bytes
  735 bytes
  sha256 ac0148a52d8b06514e2a891d8e617c0f95ef93afcd0bd318a2ba6ec82d9ba749

selected source binding, canonical JSON bytes
  582 bytes
  sha256 21ffd217b579171d53b859faaf1d9b310088d2d97dd09378366c8d6a3ecff585

bound research submission
  sha256 c0694352bba325f417017eaf7b668eb26780f490189bc083e266b89983128800

runtime/spider_universal_second_campaign/campaign.snapshot.json
  6,655 bytes
  sha256 82e4819bf8a979b9d7c4dce6702247a29b4f4a3049f5e2c34fe6f63f5996ac8d

runtime/spider_universal_fourth_campaign/campaign.snapshot.json
  24,826 bytes
  sha256 80290c44ee3b6f753e4902ae0f8b189be3a2e80a726d1d23d65aaff9933ebf69
```

The exact mathematical and semantic predecessors read were:

| Path | Bytes | SHA-256 |
|---|---:|---|
| `runtime/spider_universal_round2/five_arm_literature_verification.md` | 15,618 | `e23852fe2a3ef87e519b657034f22bfae81eed45a24897354615d053cc7e64f5` |
| `runtime/spider_universal_round4/five_arm_complement.md` | 18,326 | `2007e20aa48f83a7e32750acc6ecd7dc7c7842a52582249c3c3940cf21a4f928` |
| `runtime/spider_universal_round4/walecki_cuts_formalization.md` | 8,359 | `2c6f6a761891e8c9c52f3c334fa5581a96f571513d307e2de4e31c87dd5052b1` |
| `runtime/spider_universal_round5/cpq_exceptional_small_p.md` | 20,081 | `69a5380bea41e55867d961247d0988cee33de222bacc7a75dacd46981e7029e9` |
| `runtime/spider_universal_round5/cpq_p_ge_26.md` | 17,796 | `932ff239879cddbaf0dfba5d477a950c3b429fd70463703fab743c70d8d8f250` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/HubZeroReduction.lean` | 7,937 | `6e310ff58011759017aae450d97c9679c821724c151d74e708295311935350d1` |
| `spider_pack/lean/ProofGraphSpiders/Spider.lean` | 11,199 | `42998951f476e63ba48f36b01a61e7eb09067b95498e421bb20a1bd7ac2b1718` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/WaleckiCuts.lean` | 59,527 | `8aeb16b82ffc411baaef3e66a0ce60f7c82f0ea8d8045fc25bdc4a8efb7df084` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/WaleckiCutsAudit.lean` | 1,245 | `adcc01055b0f1a36cd07e4b95ab90a51fab8b5e4fd5b98c8e102fe7e4fc58797` |

The two round-five `C` reports are hostile-reviewed mathematical discovery
inputs, not silently upgraded Lean theorems here.  Conversely, the A--E
theorems cited from `WaleckiCuts.lean` are already kernel checked, but remain
ProofGraph-authority-inert until the project's separate promotion process says
otherwise.

Brandon J. Patterson's 2017 Ball State thesis, *New Classes of Graceful
Spiders and Related Computational Results*, was consulted only as historical
context.  Its computation through order 16 motivated a broader zero-branch
conjecture; it is not an input to any proof below.

## Independent derivation of the exact residual set

Fix the project's sorted scope

```text
2 <= a0 <= a1 <= a2 <= a3 <= a4,
M = a0+a1+a2+a3+a4.
```

The reviewed literature regions are

```text
N := a4 <= a0+1                         (near uniform),
L := a0=a1=a2=a3=2                      (four two-edge arms).
```

Since all variables are integers and sorted, the complement of `N union L` is
exactly

```text
a4 >= a0+2  and  a3 >= 3.               (1)
```

This rederives, rather than merely copies, the routed predicate.

The complete reviewed `Q/C` route covers every sorted triple-two profile:

```text
a2=2  iff  a0=a1=a2=2.
```

Indeed, `a3=2` lies in `L`; `a3=3` is the complete endpoint-10/`Q(q)` ray;
and every `a3=p>=4`, `a4=q>=p` is covered by the two reviewed `C(p,q)`
reports.  Therefore removing that whole route from (1) is exactly the same as
requiring `a2>=3`.  Because this already implies `a3>=3`, the broad residual is

```text
R0 := 2 <= a0 <= a1 <= a2 <= a3 <= a4
      and a2 >= 3
      and a4 >= a0+2.                    (2)
```

Finally remove the already Lean-closed Walecki A--E profiles.  With odd `d`,
they are

```text
A ((d+1)/2,d,d,d,d),                   d>=5
B ((d+1)/2,d,d,2d,3d),                 d>=3
C (d,d,(3d+1)/2,2d,3d),                d>=3
D ((d+1)/2,d,d,2d,4d),                 d>=3
E (d,(3d+1)/2,2d,3d,3d),               d>=3.
```

Thus the exact target of this node is

```text
R := R0 minus the five parametric sets A,B,C,D,E.          (3)
```

No finite-search observation is used in this set identity.

## Proof-level reduction: the top-five rooted path cover

For a profile in (2), define `TopFivePathCover(a0,...,a4)` to mean that there
are five ordered nonempty blocks `B0,...,B4` such that

```text
length(Bi) = ai;
flatten [B0,...,B4] is a permutation of [1,...,M];
the five heads are a permutation of [M-4,M-3,M-2,M-1,M];
all within-block consecutive absolute differences together are a
  permutation of [1,...,M-5].
```

This is an exact sufficient normal form.  Put the hub label `0` in front of
the blocks in sorted arm order.  The five hub edges have differences
`M-4,...,M`, while the `M-5` internal edges have differences `1,...,M-5`.
The block flattening supplies every nonzero vertex label exactly once.  Hence
the resulting deterministic project certificate satisfies both exact ranges
in `IsHubZeroGraceful`.

The converse also holds *within this normal form*: any hub-zero graceful
certificate whose five arm heads are the top five labels necessarily leaves
exactly `1,...,M-5` for its internal differences.  Thus the stronger branch is
equivalent to the following graph problem:

> Partition the labeled vertices `1,...,M` into five paths of prescribed
> orders `a0,...,a4`, whose root set is exactly `{M-4,...,M}`, using every
> edge difference `1,...,M-5` exactly once.

This path-cover statement is the sharpest new conjectural construction target
found by this node.  It is stronger than `FiveArmHubZeroPremise`, not a renamed
version of it.

## Exact signed-sum and first-layer constraints

These constraints are useful both for falsification and for designing a real
recurrence.  Orient each rooted path away from its root.  Let its final label
be `z_i`; let `epsilon_d` be `+1` or `-1` according as the edge of difference
`d` rises or falls in that orientation; and put

```text
D = 1+2+...+(M-5) = (M-5)(M-4)/2.
```

Telescoping gives the exact identity

```text
sum_i z_i - (5M-10) = sum_{d=1}^{M-5} epsilon_d d.          (4)
```

Equivalently there is a subset `K` of `{1,...,M-5}` such that

```text
sum(K) = (D + 5M-10 - sum_i z_i)/2.                         (5)
```

In particular

```text
sum_i z_i = D+5M-10 (mod 2),
-D <= sum_i z_i-(5M-10) <= D.                              (6)
```

There is also a componentwise parity condition.  If `D_i` is the set of
internal differences assigned to arm `i`, then

```text
z_i - head(B_i) = sum_{d in D_i} epsilon_d d,
z_i - head(B_i) = sum(D_i) (mod 2).                         (7)
```

For a still cheaper bound, let `f_i` be the five depth-one labels.  They all
lie in `1,...,M-5`, below every top-five root, so their first-edge differences
sum to

```text
(5M-10) - sum_i f_i <= D.                                  (8)
```

These are necessary conditions, not a proof that a compatible partition of
the differences into paths exists.

### Reconciliation with the old `S(2,2,2,2,2)` obstruction

The old obstruction is real and does not conflict with the new evidence:
`(2,2,2,2,2)` has `a2=2`, so it is outside (2).  More strongly, the top-five
normal form is impossible for the following three small non-core profiles.

1. For `(2,2,2,2,2)`, `M=10`.  The roots sum to `40`, the five other labels
   sum to `15`, so the five internal differences would sum to `25`, not
   `1+...+5=15`.
2. For `(2,2,2,2,3)`, `M=11`.  Let `y` be the depth-two label on the long
   arm.  The five depth-one labels are the other members of `{1,...,6}`.
   Their five root differences already sum to
   `45-(21-y)=24+y>21`, before adding the final internal edge.
3. For `(2,2,2,3,3)`, `M=12`.  Write the two long-arm suffixes as
   `x1,y1` and `x2,y2`.  Exact summation would force

   ```text
   y1+y2+|x1-y1|+|x2-y2| = 6.                              (9)
   ```

   For distinct positive labels, `y+|x-y|` equals `x` when `x>y` and
   `2y-x` when `x<y`.  The only two disjoint ordered pairs that can make the
   two terms in (9) total six are `(x,y)=(2,1)` and `(4,3)`.  Both final
   edges then have difference one, contradicting distinct differences.

The complete solver independently returned `UNSAT` for these three normal
forms in respectively 163, 974, and 4,403 entered states.  Among all 197
sorted minimum-two profiles with `M<=22`, these were the only top-five-normal-
form failures.  The mathematical contradictions above, not the DFS status,
establish their failure.  All three lie outside this node's exact core target.

## Proof-level classification: on `R0`, A--E exhaust invariant Walecki cuts

The existing Walecki theorem uses the permutation of the internal cut indices
`1,...,M-1`

```text
T_M(c) = c/2                 if c is even,
       = M-(c+1)/2           if c is odd.
```

The map is a permutation: its inverse sends `y` to `2y` below the midpoint and
to `2M-2y-1` above it.  Hence every invariant four-element cut set is a union
of cycles whose lengths sum to four.

There is at most one fixed point, namely `(2M-1)/3`, and at most one two-cycle.
For the latter, the only nontrivial parity word up to rotation is even--odd,
which forces its entries to `(2M-1)/5` and `(4M-2)/5`.  Therefore a four-set
cannot be made from two two-cycles, two fixed points plus a two-cycle, or four
fixed points.  It must be either one four-cycle or one three-cycle together
with the fixed point.

Writing `E/O` for the parity of successive cut indices, the remaining parity
words, up to cyclic rotation, give exactly these sets.  Direct substitution in
`T_M` proves every row.

| cycle type | `M` | invariant cuts | sorted gaps |
|---|---:|---|---|
| `EEO` plus fixed | `(9d+1)/2` | `{d,2d,3d,4d}` | A |
| `EOO` plus fixed | `(21d+1)/2` | `{3d,6d,7d,9d}` | E |
| `EEEO` | `(17d+1)/2` | `{d,2d,4d,8d}` | D |
| `EEOO` | `(15d+1)/2` | `{d,2d,4d,7d}` | B |
| `EOOO` | `(17d+1)/2` | `{3d,5d,6d,7d}` | C |

In every row `d` is odd.  The all-even and all-odd words collapse to zero or a
fixed point; the alternating `EOEO` word collapses to a two-cycle.  Taking
successive gaps between `0`, the four displayed cuts, and `M`, and sorting,
produces exactly the A--E shapes listed above.  Requiring all gaps at least two
permits A already at `d=3`; intersecting with `R0` removes that near-uniform
profile `(2,3,3,3,3)`, leaving A's `d>=5` bound.  B--E have `d>=3` and lie in
`R0`.

Consequently, inside `R0`, the general invariant-cut theorem has no
undiscovered profile outside A--E.  Other Walecki *twizzlers* or other graceful
path permutations might still work; this result exhausts only the exact `T_M`
template already formalized and only after the inherited literature regions
have been removed.

A separate cycle enumerator checked the classification through `M=5000`:

```text
PASS M=2..5000 valid_invariant_sets=1710
     A=555 B=332 C=293 D=293 E=237

/tmp/walecki_four_cut_classify.py
  2,395 bytes
  sha256 e67b0da1285ea4668d6f228a1303ebeb865df9a1b35005f9a0097c5843f65448
```

The symbolic cycle argument is the proof; the enumeration is a transcription
and boundary check.

## Falsification-first exact search on the residual

### Complete encoding

For each fixed profile, the solver selects exactly one undirected label edge
`{x,x+d}` for every difference `d=1,...,M`.  In top-five mode it forces
`{0,d}` for `d=M-4,...,M` and forbids any other hub edge.  A rollback union-
find rejects cycles, degrees are capped at five for `0` and two elsewhere, and
the hub degree must finish at five.

At completion there are `M` acyclic edges on `M+1` labeled vertices, hence the
graph is connected.  With the degree bounds it is exactly five paths meeting
at `0`.  A final traversal compares their sorted lengths with the requested
profile.  Candidate differences are chosen by an exact minimum-remaining-
values rule; every admissible pair for the selected difference is explored
before `UNSAT` can be returned.

The separate Python driver parses every emitted block list and independently
checks:

1. exact arm lengths;
2. labels exactly `0,...,M`;
3. differences exactly `1,...,M`; and
4. the requested Walecki-family exclusion.

Thus a returned certificate is checked against the project semantics rather
than trusted because the DFS said `SAT`.

### Exact tested universe and result

The complete region was

```text
R and M<=30.
```

There are 986 profiles satisfying `R0` in that range.  Four are already
Walecki A--D instances: A and B at `M=23`, C and D at `M=26`.  Removing them
leaves exactly 982 profiles.  With a per-profile cap of 500,000,000 entered
states and 45 seconds, the result was

```text
profiles=982
SAT=982
UNSAT=0
NODE_CAP=0
TIMEOUT=0
entered_states=291,159,734
wall_seconds=104.835083
canonical_certificate_stream_sha256=
  5876ac9b108b67b3e4c0bc16a273492501ed695a79ed1378a9da7ea4f54030b0
```

The stream record for a profile is its comma-separated tuple followed by its
five comma-separated arm blocks, delimited by semicolons and terminated by
newline, in the deterministic generator order.  The stream itself was not
retained.

| `M` | profiles | entered states | maximum for one profile |
|---:|---:|---:|---:|
| 14 | 1 | 3,743 | 3,743 |
| 15 | 3 | 12,107 | 4,667 |
| 16 | 5 | 11,270 | 3,164 |
| 17 | 8 | 55,730 | 11,006 |
| 18 | 12 | 148,920 | 38,582 |
| 19 | 17 | 97,609 | 10,790 |
| 20 | 23 | 375,971 | 34,776 |
| 21 | 30 | 857,554 | 136,797 |
| 22 | 39 | 630,293 | 36,825 |
| 23 | 47 | 2,254,394 | 123,891 |
| 24 | 61 | 4,192,238 | 189,407 |
| 25 | 75 | 3,801,097 | 137,984 |
| 26 | 89 | 12,466,084 | 436,488 |
| 27 | 109 | 24,911,792 | 686,885 |
| 28 | 130 | 24,485,596 | 2,145,904 |
| 29 | 153 | 74,162,533 | 1,605,715 |
| 30 | 180 | 142,692,803 | 4,615,416 |

The hardest profile by entered states was `(5,6,6,6,7)`.  Search growth is
clearly uneven; the absence of a cutoff through 30 is not an asymptotic claim.

### Three explicit arithmetic certificates

Each row lists its arms outward from the common zero hub.  The bracketed lists
on the right are the corresponding hub-started differences.

```text
S(2,2,3,3,4), M=14
  [12,8]       [12,4]
  [10,1]       [10,9]
  [14,9,2]     [14,5,7]
  [11,3,6]     [11,8,3]
  [13,7,5,4]   [13,6,2,1]

S(3,4,5,6,7), M=25
  [22,8,10]             [22,14,2]
  [23,13,14,7]          [23,10,1,7]
  [25,17,4,16,5]        [25,8,13,12,11]
  [24,15,11,6,12,9]     [24,9,4,5,6,3]
  [21,1,20,2,19,3,18]   [21,20,19,18,17,16,15]

S(5,6,6,6,7), M=30
  [28,14,11,15,9]       [28,14,3,4,6]
  [30,22,4,21,5,20]     [30,8,18,17,16,15]
  [29,19,6,18,7,16]     [29,10,13,12,11,9]
  [27,8,13,12,10,17]    [27,19,5,1,2,7]
  [26,1,25,2,24,3,23]   [26,25,24,23,22,21,20]
```

In each case the labels on the left are exactly `1,...,M` and the displayed
differences on the right are exactly `1,...,M`.  These are three finite proofs,
not formulas for their surrounding families.

### Larger probes and honest cutoffs

The same stronger normal form also returned checked witnesses for
`(2,2,3,3,20)` at 1,270,545 states, `(3,3,3,3,20)` at 2,395,805 states,
and `(5,6,7,8,9)` at 21,229,380 states.  Parallel 30-second probes stopped
without a result on eight profiles ranging from `(2,2,3,3,40)` (`M=50`) to
`(20,21,22,23,24)` (`M=110`).  Those stops occurred between 15,073,280 and
60,293,120 entered states.  They are search-order and scheduling facts only:
none is `UNSAT`, an obstruction, or evidence against the conjecture.

### Exact transient tool facts

```text
/tmp/hubzero_spider_search.cpp
  5,324 bytes
  sha256 5a69afb6e40499a895f4b78381dc8ed08eab0d9f20c0f83ca46bcf0a4b271d92

/tmp/hubzero_spider_search
  48,968 bytes
  sha256 26e34c34586b44344b650bf11051db57c8366fab9968e3f8e037d85b87590b3f

/tmp/hubzero_sweep.py
  4,038 bytes
  sha256 a18179101ac97814734eb8df9663aa454e7edfee8aa739bcc07574d6eb0b25fd
```

The binary was built with `g++ (Ubuntu 15.2.0-16ubuntu1) 15.2.0`, `-O3`, and
`-std=c++20`.  The independent driver used Python 3.14.4.  The host reported
Linux `7.0.0-15-generic x86_64` and eight online processors.

## Why the obvious extension recurrence fails

The path-cover normal form suggests induction, but a tempting append-only lift
is impossible.  Suppose a cover at size `M` is translated by `r`, so its old
labels become `r+1,...,M+r`; its roots then become exactly the new top five
`M+r-4,...,M+r`.  Keep every old internal edge and try to append the new low
labels `1,...,r` only beyond old leaves.

The retained edges still use `1,...,M-5`, so the new edges would have to use

```text
M-4,...,M+r-5.
```

The largest new difference `M+r-5` cannot join two new labels, whose difference
is at most `r-1`.  If it joins new label `b` to a translated old leaf `ell+r`,
then

```text
ell+r-b = M+r-5,
ell = M+b-5 >= M-4.
```

But old labels `M-4,...,M` are precisely the five roots, and no root is a leaf
because every arm has length at least two.  This is a contradiction for every
`r>=1`.

Therefore a real recurrence must do more than translate an old witness and
append low labels.  It must rewire a bounded crack, shift only one side of a
cut so selected old differences change, or carry a stronger endpoint invariant
that supports a Walecki zipper.  The fixed-crack and fourteen-step recurrences
in the `C(p,q)` work are the right structural models; blindly extending the
five leaves is not.

## Exact remaining frontier and successor

The Walecki classification proves that no additional case of (3) is hidden in
the already formalized invariant-cut theorem.  This node found no new
quantified family.  Therefore the exact *symbolic* frontier after its results
remains

```text
R = {sorted profiles with a2>=3 and a4>=a0+2} minus A--E.   (10)
```

At the bounded falsification level, the remainder of (10) through `M=30` is
empty under the strictly stronger top-five normal form; the first untested
complete layer is `M=31`.  The three displayed profiles can separately be
removed as explicit finite arithmetic theorems, but doing so does not change
the useful parametric description (10).  No ProofGraph claim status changes.

The sharp successor statement is:

```text
For every profile in R, TopFivePathCover(a0,a1,a2,a3,a4).
```

A productive next worker should search for a richer inductive invariant on
these five rooted paths: prescribed leaf labels or a fixed number of
low/high-crossing cracks, plus a symbolic operation that changes selected arm
orders and advances `M` by a fixed period.  It should use the signed-sum and
component parity equations (4)--(8) as hard filters, and it should target a
finite residue basis plus an explicit zipper rather than merely raising the
DFS bound.

## Honest conclusion

No counterexample was found.  The exact remaining five-arm core has a much
cleaner shape than the original literature complement, and every tested member
admits an unexpectedly strong certificate: its five hub neighbors are the five
largest labels.  This held for all 982 exact residual profiles through 30
edges, even though the same normal form is provably false at the old
`S(2,2,2,2,2)` base outside the core.

The discovery also closes a misleading branch on the exact residual scope:
A--E are not merely five examples from the invariant Walecki criterion; inside
`R0` they exhaust that criterion.  The remaining work is a genuinely new
rooted-linear-forest construction or a different graceful-path twizzler.
`FiveArmHubZeroPremise` and the universal six-arm root remain open and
authority-inert.
