# Authority-inert note: complete shifted blocks for `S(2,2,e)` at starts two and three

Status: pre-freeze paper-level construction.  This note is not a ProofGraph
authority node, campaign record, Lean proof, SAT exhaustion, TopThree theorem,
or closure claim for the five- or six-arm spider problem.

## 1. Target and exact theorem

Write `S(2,2,e)` for the zero-hub three-arm spider whose root-to-leaf
nonhub arm orders are `2,2,e`.  If `Q=e+4`, an **`s`-shifted block** is an
injective labeling with

```text
hub label       = 0,
nonhub labels   = [s,s+Q-1],
edge differences= [1,Q].
```

**Theorem.**  For every integer `e>=2`, `S(2,2,e)` has an `s`-shifted
block for each `s` in `{2,3}`.

The proof consists of the generic tail lemma below, two alpha-crossing
cracks, and the 48 literal finite certificates in Section 4.

## 2. Shifted-alpha tail lemma

The lemma is stated for an arbitrary zero-hub spider because no part of its
proof uses the two short arm orders.

Let a zero-hub spider with `Q` edges have an `s`-shifted block and an integer
cut `k` such that every edge, including every hub edge, has one endpoint at
most `k` and the other greater than `k`.  Select an arm with order `r` and
far leaf `z`.  Define its positive seam `h` in either of the two ways

```text
low leaf:   z=k+1-h,
high leaf:  z=k+h.
```

Then for every `T>=h`, increasing only the selected arm order from `r` to
`r+T` produces another `s`-shifted block.

Here is the construction.  Add `T` to every old label greater than `k` and
leave all labels at most `k` fixed.  Since every old edge crosses the cut,
its difference `delta` becomes `T+delta`.  Thus the old edges now supply
exactly `[T+1,T+Q]`.  The old labels become

```text
[s,k] union [k+T+1,s+Q+T-1],
```

and the unused interval is `[k+1,k+T]`.

Use the standard arbitrary-endpoint theorem for graceful paths: on a path
of `T` vertices, any prescribed endpoint can receive any label in
`[0,T-1]`.  Choose the prescribed endpoint label

```text
low leaf:   p=T-h,
high leaf:  p=h-1.
```

Both coordinates lie in `[0,T-1]` because `1<=h<=T`.  Translate that path
by `k+1` and append its prescribed endpoint to the selected old leaf.  In
the low case the joining edge is

```text
|(k+1+T-h) - (k+1-h)| = T.
```

In the high case the shifted old leaf is `k+h+T`, so the joining edge is

```text
|(k+h+T) - (k+1+h-1)| = T.
```

The new tail's internal edges supply `[1,T-1]`.  Hence the tail and joining
edge supply `[1,T]`, disjoint from the shifted old differences
`[T+1,T+Q]`.  Its labels fill the unique unused interval, so the final
nonhub label set is `[s,s+Q+T-1]`.  Exactly `T` vertices and edges were
appended to the selected arm.  This proves the lemma in both orientations.

The arbitrary-endpoint path theorem used here is the input recorded in
Panpa--Imnang--Wasuanankul, Theorem 2.2, and in M. A. Ollis, *Sequences in
dihedral groups with distinct partial products*, Australasian Journal of
Combinatorics 78(1) (2020), Section 5:

```text
https://ajc.maths.uq.edu.au/pdf/78/ajc_v78_p035.pdf
SHA-256 943d6067b69b307c4fea44f909cc189887881710a355be31c77911aa164f46af
```

## 3. The two exact alpha cracks

Each arm word below is written from root to leaf; the hub `0` is implicit.
The `ALPHA` lines are machine-readable inputs to the standalone replay.

```text
ALPHA s=2 r=14 cut=10 seam=8 orientation=low :: 14,4 | 17,2 | 18,5,16,9,13,8,11,10,12,6,15,7,19,3
ALPHA s=3 r=20 cut=14 seam=10 orientation=low :: 22,3 | 24,4 | 23,9,20,7,25,8,17,14,15,13,18,6,21,11,19,12,16,10,26,5
```

For the first row, the labels are `[2,19]`, the differences are `[1,18]`,
and every edge crosses cut `10`.  Its selected long leaf is `3=10+1-8`.
For the second row, the labels are `[3,26]`, the differences are `[1,24]`,
and every edge crosses cut `14`.  Its selected long leaf is `5=14+1-10`.

Applying the low-leaf tail lemma gives the exact rays

```text
TAIL s=2 base_r=14 cut=10 seam=8 orientation=low threshold=22
TAIL s=3 base_r=20 cut=14 seam=10 orientation=low threshold=30
```

Indeed, `e=r+T` and the lemma requires `T>=h`, so the thresholds are
`14+8=22` and `20+10=30`.

## 4. Complete finite certificate table

The following table covers every value below the corresponding tail
threshold: `s=2,e=2..21` and `s=3,e=2..29`.  In a row

```text
CERT s=<s> e=<e> :: <first short arm> | <second short arm> | <long arm>
```

the three arms are written root-to-leaf and the zero hub is implicit.

```text
CERT s=2 e=2 :: 6,2 | 5,7 | 3,4
CERT s=2 e=3 :: 6,8 | 5,2 | 7,3,4
CERT s=2 e=4 :: 8,5 | 6,2 | 7,9,4,3
CERT s=2 e=5 :: 9,5 | 7,2 | 8,6,3,4,10
CERT s=2 e=6 :: 9,6 | 8,2 | 10,5,7,3,4,11
CERT s=2 e=7 :: 11,7 | 10,5 | 9,2,8,6,3,4,12
CERT s=2 e=8 :: 12,7 | 11,5 | 10,2,9,13,4,3,6,8
CERT s=2 e=9 :: 10,3 | 13,2 | 12,4,8,7,9,6,11,5,14
CERT s=2 e=10 :: 14,9 | 13,7 | 12,2,11,3,10,6,8,5,4,15
CERT s=2 e=11 :: 15,9 | 14,7 | 13,2,12,3,11,8,6,10,5,4,16
CERT s=2 e=12 :: 16,10 | 15,7 | 14,2,13,3,12,17,4,11,8,6,5,9
CERT s=2 e=13 :: 17,10 | 16,7 | 15,2,14,3,13,8,6,9,5,11,12,4,18
CERT s=2 e=14 :: 14,4 | 17,2 | 18,5,16,9,13,8,11,10,12,6,15,7,19,3
CERT s=2 e=15 :: 19,11 | 18,7 | 17,2,16,3,15,12,6,13,8,10,9,5,14,4,20
CERT s=2 e=16 :: 20,13 | 19,7 | 18,2,17,3,16,21,4,15,5,14,6,12,8,11,9,10
CERT s=2 e=17 :: 21,14 | 20,7 | 19,2,18,3,17,9,11,10,13,8,12,6,15,5,16,4,22
CERT s=2 e=18 :: 22,13 | 21,7 | 20,2,19,3,18,23,4,17,5,16,6,14,11,10,12,8,15,9
CERT s=2 e=19 :: 23,15 | 22,7 | 21,2,20,3,19,10,12,11,14,8,13,9,16,6,17,5,18,4,24
CERT s=2 e=20 :: 24,14 | 23,7 | 22,2,21,3,20,25,4,19,5,18,6,17,8,16,9,15,11,12,10,13
CERT s=2 e=21 :: 25,16 | 24,7 | 23,2,22,3,21,10,13,12,14,9,17,11,15,8,18,6,19,5,20,4,26
CERT s=3 e=2 :: 6,8 | 5,4 | 3,7
CERT s=3 e=3 :: 7,9 | 6,3 | 5,4,8
CERT s=3 e=4 :: 8,5 | 7,3 | 6,4,9,10
CERT s=3 e=5 :: 8,5 | 7,3 | 9,10,4,6,11
CERT s=3 e=6 :: 9,5 | 8,3 | 10,12,6,7,4,11
CERT s=3 e=7 :: 10,5 | 9,3 | 11,7,4,12,13,6,8
CERT s=3 e=8 :: 12,8 | 11,5 | 10,3,6,14,13,4,9,7
CERT s=3 e=9 :: 13,9 | 12,7 | 11,3,10,4,14,15,6,8,5
CERT s=3 e=10 :: 14,7 | 13,9 | 12,3,11,8,6,16,15,4,10,5
CERT s=3 e=11 :: 15,7 | 14,8 | 13,3,12,10,5,9,6,17,16,4,11
CERT s=3 e=12 :: 16,7 | 15,9 | 14,3,13,17,4,12,5,10,11,8,6,18
CERT s=3 e=13 :: 17,7 | 16,11 | 15,3,14,8,10,6,19,18,4,13,5,12,9
CERT s=3 e=14 :: 18,7 | 17,10 | 16,3,15,11,9,12,6,20,19,4,14,5,13,8
CERT s=3 e=15 :: 19,7 | 18,11 | 17,3,16,8,10,13,9,14,5,15,4,20,21,6,12
CERT s=3 e=16 :: 20,7 | 19,12 | 18,3,17,8,13,10,14,6,22,21,4,16,5,15,9,11
CERT s=3 e=17 :: 21,7 | 20,12 | 19,3,18,8,14,11,13,9,16,5,17,4,22,23,6,15,10
CERT s=3 e=18 :: 22,7 | 21,12 | 20,3,19,8,15,11,13,10,16,6,24,23,4,18,5,17,9,14
CERT s=3 e=19 :: 23,7 | 22,12 | 21,3,20,8,16,11,14,10,17,6,25,24,4,19,5,18,9,15,13
CERT s=3 e=20 :: 22,3 | 24,4 | 23,9,20,7,25,8,17,14,15,13,18,6,21,11,19,12,16,10,26,5
CERT s=3 e=21 :: 25,7 | 24,12 | 23,3,22,8,18,27,6,19,15,13,14,11,16,10,17,9,20,5,21,4,26
CERT s=3 e=22 :: 26,7 | 25,12 | 24,3,23,8,19,27,4,22,5,21,9,18,11,17,13,16,14,15,10,20,6,28
CERT s=3 e=23 :: 27,7 | 26,12 | 25,3,24,8,20,16,11,18,28,4,23,5,22,9,17,14,15,13,19,10,21,6,29
CERT s=3 e=24 :: 28,7 | 27,12 | 26,3,25,8,21,15,16,14,17,13,18,11,19,10,22,6,30,20,9,23,5,24,4,29
CERT s=3 e=25 :: 29,7 | 28,12 | 27,3,26,8,22,31,6,23,10,20,14,15,17,21,9,24,5,25,4,30,19,11,18,13,16
CERT s=3 e=26 :: 30,7 | 29,12 | 28,3,27,8,23,11,21,13,18,14,20,31,4,26,5,25,9,22,15,17,16,19,10,24,6,32
CERT s=3 e=27 :: 31,7 | 30,12 | 29,3,28,8,24,11,20,17,16,18,14,19,13,21,32,4,27,5,26,9,23,33,6,25,10,22,15
CERT s=3 e=28 :: 32,7 | 31,12 | 30,3,29,8,25,11,22,13,20,14,19,16,18,17,21,33,4,28,5,27,9,24,34,6,26,10,23,15
CERT s=3 e=29 :: 33,7 | 32,12 | 31,3,30,8,26,11,23,16,17,19,15,20,14,22,13,24,10,27,6,35,25,9,28,5,29,4,34,21,18
```

Each row is a direct finite witness, not an inference from a solver status.
The standalone checker parses these exact bytes, checks the label and
difference sets, and requires the exact finite coverage with no duplicate
keys.

## 5. Exhaustion of `e>=2`

For `s=2`, Section 4 handles `2<=e<=21` and the first tail ray handles every
`e>=22`.  For `s=3`, Section 4 handles `2<=e<=29` and the second tail ray
handles every `e>=30`.  These are disjoint exhaustive partitions of the
claimed ranges, completing the theorem.

## 6. Replay and provenance boundary

The finite words were discovered with a transient exact backtracking search,
and the two alpha cracks were independently rediscovered with a transient CNF
search.  Their identities are recorded only as provenance:

```text
/tmp/shifted_gap_spider_search
bytes 55568
SHA-256 188d683f7a76549455914d61e9539484f4077b928640ef98b51e573294c18d69

/tmp/shifted_alpha_three_sat.py
bytes 5427
SHA-256 ff5973248ad121653cad6d1dc0cc32b3700997bdb06806b5aa9b3accfaab8f01
```

The latter is the discovery-time snapshot identity; the mutable transient
path was subsequently reused by another search.  The hash, not the current
contents of that path, identifies the script that produced the two cracks.

All 48 finite instances were regenerated in a fresh pass from the exact
binary above and validated independently of the report words:

```text
/tmp/proofgraph_shifted_22e_regenerate.py
bytes 3285
SHA-256 24825a30126b1c0c6c3177cafbf503360682cff23fca00bbe78fb640ab280a48

PASS report_rows=48 independently_regenerated=48 regen_sha256=1f141c228d70e47cac2788d51ac6955f78b745bbc4c4adb182600096cdf75f54
```

Search statuses, node counts, and timeouts are discovery telemetry only and
are not proof inputs.  The final replay is a deterministic standalone parser
and arithmetic verifier; it invokes neither search program nor a SAT solver.
In addition to the two low-leaf rays used in the proof, it separately checks
the high-leaf algebra and exercises that orientation on the alpha-crossing
`s=2,e=9` finite row at cut `7`, seam `7`.  That redundant probe is included
only to audit the two-orientation lemma; it is not used to change the stated
finite/tail partition.

Standalone deterministic checker:

```text
/tmp/proofgraph_shifted_22e_audit.py
bytes 13714
SHA-256 bfc114fb8408f6712ef1b6ab09c27d5a85fc789d5b325c68033a55c8b053a1d9

PASS finite_rows=48 finite_edges=856 alpha_bases=2 tail_examples=9 orientation_checks=96 certificate_mutations=48 report_mutations=7
```

This note proves only the two starts `s=2,3` for the family `S(2,2,e)`.  It
makes no arbitrary-start claim, no TopThree claim, no universal shifted
three-arm theorem, no new five-arm or six-arm closure claim, no Lean claim,
and no authority or campaign mutation.  In particular, inserting the `s=3`
family into the existing five-arm splice recovers an already closed
one-outlier ray; it is useful structural redundancy, not a new ProofGraph
frontier point.
