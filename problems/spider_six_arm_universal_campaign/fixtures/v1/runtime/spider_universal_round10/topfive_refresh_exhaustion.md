# Round-10 authority-inert discovery: complement-refresh cannot exhaust the frontier

Date: 2026-08-15 UTC

## Authority boundary and result

This is free-form mathematical discovery output.  It is not a Lean theorem,
a ProofGraph evidence or validation receipt, an activation, a closure, or a
claim-status update.  This worker created no ProofGraph records and edited no
core, Lean, test, typed-frontier, campaign, or shared documentation file.

```text
authority=false
claim_status=null
proofgraph_records=0
proofgraph_attempts=0
```

The inherited chosen TopFive frontier is

```text
R minus (F union E union G union H union K).              (1)
```

The principal result is negative but decisive for strategy: the existing
nine-vertex complement-refresh recurrence cannot be an exhaustion or
finite-basis mechanism for (1).

1. A sorted profile `a=(a0,...,a4)` can be the *length image* of one refresh
   exactly when

   ```text
   a0 >= 3 and a1 >= 4.                                  (2)
   ```

   Its exact arithmetic terminal boundary is therefore

   ```text
   a0=2  or  (a0=a1=3).                                  (3)
   ```

   This boundary is infinite inside (1).
2. At certificate level, an exact local signature characterizes precisely
   which TopFive covers are refresh images.  It requires much more than (2):
   four low leaves and nine forced endpoint seams.  The inverse is explicit.
3. There is an infinite family *with proved paper-level TopFive covers* on
   the terminal boundary:

   ```text
   J_t = (2,2,3,3,24+32t),  t >= 0.                      (4)
   ```

   An exact alpha base at total 34 has a repeatable seam of size 16, so the
   reviewed alpha zipper proves every member of (4).  Every `J_t` lies in
   (1), while `a0=2` makes every inverse refresh arithmetically impossible.
   Thus even restricting attention to known TopFive-positive profiles does
   not restore eventual refresh descent.
4. A complete exact census of the post-`K` frontier through total 30 gives
   980 profiles: 759 fail (2), 189 are certified refresh images, and 32 pass
   (2) but have no refresh-ready TopFive precursor.  There were zero timeouts
   and zero node-cap stops.

The useful next construction must therefore handle at least the infinite
boundary (3), or use a different recurrence which changes more than four
arms by two and one arm by one.  Repeating isolated complement-refresh rays
cannot by itself finish the universal theorem.

Nothing here proves all of (1), all of `R`, `FiveArmHubZeroPremise`, or the
universal six-arm graceful-spider theorem.  The family (4) is a new strict
positive subtraction at paper level, not a root closure.

## Frozen context and exact predicates

The following project files were read as mathematical context.  Their byte
identities were recomputed before this report was frozen.

| Path | Bytes | SHA-256 |
|---|---:|---|
| `runtime/spider_universal_round9/topfive_successor_discovery.md` | 22,880 | `bc1bf5a79da54be30d72efa798a1481635f21359ca8b2763bdd4388059ed1e84` |
| `runtime/spider_universal_round9/topfive_complement_refresh_k_formalization.md` | 8,372 | `1fa65a1d7081fadabe872a146b2f14da910ceca3b297134f3804b37872dcc319` |
| `runtime/spider_universal_round8/topfive_frontier.scope.json` | 11,397 | `6db7c8959a7ca3a659d94e036a8cd3e1d5046078be4a0e73d9023325724eb782` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFivePathCover.lean` | 16,044 | `6351f068b77dd4daa7b808862c50103268fa4ee717e9f4e024bd582d53bac224` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveComplementRefresh.lean` | 54,088 | `9a4bb9afdfb7b922c3b7c94c41b444a2001fd755cb5348961235191ee24831c6` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveComplementRefreshAudit.lean` | 4,423 | `a1403d83c1bb83e60f8e95a49a4c604f07c1c5d949a0d2f607e9284800945256` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveZipper.lean` | 58,294 | `8e5fc0b217b32122fc8e7cbad58f1330004521fa06e75eb2024cc62737126067` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveZipperSortedAll.lean` | 9,392 | `c5fef57b4cac9b86c85b6a6737e16831203a398706c9c6e8b0036d1715a02200` |

For a sorted profile, the exact residual is

```text
2 <= a0 <= a1 <= a2 <= a3 <= a4,
a2 >= 3,
a4 >= a0+2,
```

minus the five Walecki families, for odd `d`,

```text
A   ((d+1)/2,d,d,d,d),                   d>=5,
B   ((d+1)/2,d,d,2d,3d),                 d>=3,
C   (d,d,(3d+1)/2,2d,3d),                d>=3,
D   ((d+1)/2,d,d,2d,4d),                 d>=3,
E_W (d,(3d+1)/2,2d,3d,3d),               d>=3.
```

The positive families removed before this node have their exact inherited
meanings:

* `F` is the finite-word alpha-zipper closure of `(2,4,6,8,11)`;
* `E` is the finite-word alpha-zipper closure of `(2,4,6,8,10)`;
* `G_t=sort(2+2t,4+2t,6+2t,8+2t,11+t)`;
* `H_t=sort(2+2t,4+t,6+2t,8+2t,10+2t)`;
* `K_t=sort(2+2t,2+2t,4+2t,4+2t,18+t)`.

Absence of a family witness is not used as evidence of membership in (1).
All set separations proved below are symbolic.

## Exact inverse theorem for complement refresh

Let a TopFive cover at old total `M` consist of rooted blocks `B_i`, with
heads `r_i`, and suppose exactly four designated blocks have leaves
`1,2,3,4`.  The reviewed complement refresh puts `N=M+9`, reflects old labels
by

```text
phi(x)=M+5-x=N-4-x,
```

prepends `r_i+9` to every reflected block, and appends the unchanged low leaf
on the four designated blocks.  It adds two vertices to those four arms and
one to the fifth.

The operation has an exact converse.  A TopFive cover `C` at total `N` is
the image of this refresh if and only if its oriented blocks satisfy all of
the following local conditions.

1. Exactly four blocks end in `z=1,2,3,4`, one each.  Those blocks have length
   at least four; the remaining block has length at least three.
2. If a block head is `h`, its second label is

   ```text
   N+5-h.                                                 (5)
   ```

3. If a block ends in `z` from `{1,2,3,4}`, its penultimate label is

   ```text
   N-4-z.                                                 (6)
   ```

To invert, remove every head, remove the terminal `z` from the four low-leaf
blocks, and reflect every remaining label by

```text
psi(x)=N-4-x.                                             (7)
```

This is both necessary and sufficient, not merely a heuristic signature.
Necessity follows by reading the forward formula.  For sufficiency, removing
the five heads `N-4,...,N` and the four leaves `1,...,4` leaves exactly the
label interval `5,...,N-5`; (7) maps it bijectively to
`1,...,M`, where `M=N-9`.

Write a target head as `h=N-4+j`, `0<=j<=4`.  By (5), its removed head seam
has difference

```text
N-13+2j,
```

so the five head seams are

```text
N-13, N-11, N-9, N-7, N-5.                              (8)
```

By (6), the four removed tail seams have differences

```text
N-6, N-8, N-10, N-12.                                   (9)
```

Together (8)--(9) are exactly `N-13,...,N-5`.  Since `C` used all internal
differences `1,...,N-5`, the retained edges use exactly
`1,...,N-14 = 1,...,M-5`.  Reflection preserves them.  Finally, (5) and (7)
send the five second labels to `h-9`, namely the old top-five roots
`M-4,...,M`.  Therefore the recovered blocks satisfy every TopFive field,
and their four designated leaves are again exactly `1,2,3,4`.

This proves a bijection between refresh-ready predecessor certificates and
target certificates satisfying (5)--(6).  In particular, the presence of
four low leaves alone is not enough, and neither is the arithmetic condition
proved next.

## Exact arithmetic image and its infinite terminal boundary

Forget labels temporarily and retain path identities.  If path `j` is the
unique unextended path, one refresh maps predecessor lengths `b_i>=2` to

```text
b_j+1 on j,
b_i+2 on i != j.                                        (10)
```

Thus every target image has one coordinate at least three and four
coordinates at least four.  After sorting, this is precisely (2).

Conversely, suppose (2) holds.  If `a0=3`, use that unique smallest arm as
the unextended image: subtract one from it and two from the other four.  If
`a0>=4`, choose any arm (for example the smallest) as unextended and make the
same subtraction.  Every predecessor coordinate is at least two, and (10)
reconstructs the target multiset.  This proves the equivalence.

The negation of (2), under sorted integer lengths at least two, is exactly
(3).  Repeated arithmetic inversion always drops total by nine, but it stops
on this boundary, whose total is not bounded.  For example,

```text
L_n=(2,2,3,3,n), n>=4,                                  (11)
```

lies in `R`: it satisfies the two residual inequalities and its first two
coordinates exclude each exact Walecki shape.  It also lies outside all five
known discovery families.  It has two or three odd arms, while `F`, `E`,
`G`, `H`, and `K` have respectively one, zero, at most one, at most one, and
at most one odd arm.  Hence every `L_n` belongs to (1), and none admits even
a profile-level inverse.

This already rules out a finite set of individual refresh bases.  The next
section strengthens it: infinitely many members of (11) have explicit
TopFive covers.

## An infinite TopFive-positive obstruction ray

At total `M=34` and alpha cut `c=16`, the following blocks have lengths
`(2,2,3,3,24)`:

```text
[31,2]
[30,3]
[33,5,29]
[32,6,28]
[34,16,17,15,18,14,19,13,20,12,21,11,22,10,23,9,
 24,8,25,4,27,7,26,1].                                  (12)
```

Their flattened labels are exactly `1,...,34`, their heads are exactly
`30,...,34`, and their internal differences are exactly `1,...,29`.  Every
internal edge crosses cut 16.  The leaves are `(2,3,29,28,1)`.

The final block has low leaf

```text
1 = c+1-h  with h=16.                                   (13)
```

Apply the reviewed even alpha zipper repeatedly to this same block.  It adds
`2h=32` vertices only to that arm, changes the cut by `h=16`, and preserves
the same low seam.  At step `t` this gives

```text
lengths = (2,2,3,3,24+32t),
M_t     = 34+32t,
c_t     = 16+16t.                                       (14)
```

Thus (12)--(14) prove `TopFivePathCover(J_t)` for every natural `t` at paper
level.  The generic zipper is already kernel-checked; this node does not add
the new base to Lean.

Every `J_t` satisfies `R0`.  Its two arms of length three are its only odd
arms, which excludes `F`, `E`, `G`, `H`, and `K` exactly.  The Walecki shapes
are excluded directly: A, C, and `E_W` cannot start with two arms of length
two; B and D at their only possible first coordinate `2` have second
coordinate `3`, not `2`.  Consequently

```text
J subset R minus (F union E union G union H union K).     (15)
```

But every `J_t` has `a0=2`, contradicting the necessary image condition (2).
It follows that no `J_t` cover—not merely the displayed one—can be the image
of complement refresh.  This is the promised infinite TopFive-positive
obstruction to eventual refresh descent.

The base certificate, serialized by joining entries with commas and blocks
with `|`, with no spaces or terminal newline, has

```text
J_0_certificate_sha256=
013c8e887342f968a744e5b45c4a2b508497ed2b2cbaefb58da14f0d920b38a0
```

The original exact alpha solver rerun was

```text
command: /tmp/alpha_topfive_search_noterm 2 2 3 3 24 1000000000 60
status: SAT
entered_states: 3668
solver_source_sha256: 7540c33b72e700a6ba6f1e1d94aad3b27d04fb53cb7318c351b3a3b8c1236fd6
solver_binary_sha256: aeb04fd9609dd8aa322808a19732a59cc4274c169e222711dfb8531ce121fd5c
```

The complete certificate (12), not the solver status, is the mathematical
base proof.

## Complete bounded post-`K` census

The exact finite universe was (1) with total at most 30.  The frozen round-five
census has 982 profiles in `R` in this range.  No `F` or `G` member has total
below 31; the only `E`/`H` profile is their shared base
`(2,4,6,8,10)` at total 30; and the only `K` profile is
`(2,2,4,4,18)` at total 30.  Removing those two distinct profiles leaves
exactly 980.

For every profile satisfying (2), every possible predecessor multiset was
enumerated.  The exact forest solver forced the hub roots to be the top five
labels, capped labels `1,2,3,4` at degree one, explored one edge for every
difference, rejected cycles by rollback union-find, and at completion checked
both the precursor lengths and the sorted image (10).  Degree one makes the
four low labels literal path leaves.  A returned SAT certificate was parsed
by an independent Python verifier which checked all labels, all differences,
all heads, all lengths, the low-leaf set, and the refresh image.

The command was

```text
python3 /tmp/topfive_inverse_sweep.py 30 10 500000000
```

and the complete result was

```text
profiles=980
ARITHMETIC_UNSAT=759
SAT=189
UNSAT=32
TIMEOUT=0
NODE_CAP=0
solver_attempts_SAT=189
solver_attempts_UNSAT=65
entered_states=378127223
max_entered_states_single_attempt=10289412
canonical_row_stream_sha256=
9e5219d21e524ae61e5945de7578a310006e4c1beb99d4aad69da50d7a087d64
```

`ARITHMETIC_UNSAT` is the proved condition (3), not a solver status.  Each of
the 32 `UNSAT` profile results means every arithmetic precursor completed an
exhaustive search; some profiles have more than one precursor, accounting for
65 attempt-level UNSAT results.  No cutoff is classified as UNSAT.

| target total | arithmetic UNSAT | SAT image | exact solver UNSAT |
|---:|---:|---:|---:|
| 14 | 1 | 0 | 0 |
| 15 | 3 | 0 | 0 |
| 16 | 5 | 0 | 0 |
| 17 | 8 | 0 | 0 |
| 18 | 12 | 0 | 0 |
| 19 | 17 | 0 | 0 |
| 20 | 22 | 0 | 1 |
| 21 | 28 | 0 | 2 |
| 22 | 35 | 0 | 4 |
| 23 | 41 | 6 | 0 |
| 24 | 51 | 10 | 0 |
| 25 | 60 | 14 | 1 |
| 26 | 69 | 19 | 1 |
| 27 | 82 | 24 | 3 |
| 28 | 95 | 32 | 3 |
| 29 | 108 | 38 | 7 |
| 30 | 122 | 46 | 10 |

The first arithmetically eligible but certificate-level UNSAT target is

```text
(3,4,4,4,5),
unique precursor (2,2,2,2,3),
188 entered states.                                      (16)
```

This illustrates why (2) is not sufficient.  Conversely, the first SAT layer
is total 23.  The census is evidence about the exact normal form and bounded
region only; it is not promoted to an asymptotic theorem.

Transient exact tool identities were

```text
/tmp/topfive_inverse_search.cpp
  4,608 bytes
  sha256 bec87f934cb52be9bdb04753d8a46276f004b515d7b7d4d345002df0ee971595

/tmp/topfive_inverse_search
  sha256 1c626c80c6a5172361a6c2076d23a8f061100b33ecac55aacfa3cb1d156860fc

/tmp/topfive_inverse_sweep.py
  sha256 c569fa703820dbc89aa31092ec5bf37b3f4fba291ee28b3a1a019af3db639fad

/tmp/check_topfive_refresh_exhaustion.py
  sha256 c30aafc87ec0a12c62bfd8d106db4b1f06f6cc45235d8381578278e689b37109
```

The environment was Python 3.14.4 and Linux 7.0.0-15-generic x86_64.  The
C++ source was compiled with `g++ -O3 -std=c++20`.

## Independent symbolic-family replay

The standalone checker imported no project module.  It verified (12), ran
the alpha zipper for `t=0,...,1000`, and at every step checked exact labels,
heads, internal differences, alpha crossings, formulas (14), residual
conditions, Walecki exclusion, and the two-odd-arm invariant.  It also
constructed `K_1` by generic complement refresh and recovered `K_0` with the
explicit inverse (5)--(7).

It returned

```text
PASS J_iterations=1001 last_M=32034
J_summary_stream_sha256=b66bea19b7cfb6dc6aa009d1641f81e45a4fb3bdb3f0bb7958d0a1a29746e6fb
J_t0_certificate_sha256=013c8e887342f968a744e5b45c4a2b508497ed2b2cbaefb58da14f0d920b38a0
J_t1_certificate_sha256=6773badfe4368baf3334431423c911ea02d5f8fe0fc34d06cc049a2b52616ea6
J_t2_certificate_sha256=eea09c3f452d263322fa8ebe421bd3e758f63a91858414d0f690d19a960b9562
exact_inverse_K1_recovers_K0=true
J0_inverse_signature=false profile_arithmetic_inverse=false
```

The iteration is falsification telemetry.  The quantified proof is the exact
base plus the symbolic alpha-zipper recurrence.

## Hostile boundary audit and strategic successor

The following scope hazards were checked explicitly.

1. The inverse theorem concerns exact oriented blocks.  Sorting is allowed
   only at the profile level and does not replace conditions (5)--(6).
2. Four leaves `1,2,3,4` are necessary but not sufficient.  The five head
   seams and four tail seams must be paired exactly so that (8)--(9) remove
   the top nine internal differences.
3. Condition (2) characterizes only length images.  It is not claimed to
   construct a precursor cover; the 32 bounded UNSAT targets falsify that
   strengthening.
4. Search `UNSAT`, `TIMEOUT`, and `NODE_CAP` are separate statuses.  This run
   had no cutoff status.
5. The infinite terminal set (11) is not inferred from missing family
   witnesses.  Its separations use exact coordinate and parity invariants.
6. The stronger family (4) is not merely a profile obstruction: (12)--(14)
   give an infinite paper-level TopFive construction.
7. The alpha solver's SAT row only located (12).  The displayed certificate
   and independent checker validate it, and the symbolic zipper proves the
   parameterized family.
8. The generic zipper is kernel-checked, but the new base and resulting `J`
   theorem are not present in Lean.  No kernel claim is made here.
9. Removing `J` would strictly narrow the paper-level successor to

   ```text
   R minus (F union E union G union H union K union J),
   ```

   but this is not an exhaustion result and is not represented as a typed
   frontier by this worker.

The sharp construction target is no longer “find more refresh seeds.”  It is:

```text
Construct TopFive covers uniformly on the terminal boundary
  a0=2 or a0=a1=3,
and carry an invariant enabling a different lift off that boundary;
or replace TopFive by a weaker hub-zero normal form there.
```

Only after that boundary has a uniform construction and a compatible lift is
a finite-basis proof plausibly in sight.  The current complement-refresh
operation remains valuable for the interior, but it cannot be the sole
induction for the universal six-arm theorem.
