# Untrusted round-2 research node: residual `S(2,2,2,p,q)` family

Date: 2026-08-14 UTC

## Authority boundary

This is open-ended research output, not a proof receipt, validator result,
activation, closure record, or claim-status authority.  The exact target remains
open.  The universal statements below that are explicitly marked **conjecture**
are not proved by bounded computation.  `NODE_LIMIT` means only that a producer
stopped; it is not negative evidence.

The one retained output of this node is this Markdown report.  Search sources,
binaries, logs, and witness corpora were transient files under `/tmp`; no corpus
is silently presented as durable evidence.

## Exact target and declared context

For sorted integers `2 <= p <= q`, put

```text
M = p + q + 6.
```

The target is a labeling of the five-arm spider `S(2,2,2,p,q)` in which the
hub has label `0`, all other vertices use `1,...,M` exactly once, and the edge
differences are `1,...,M` exactly once.  Equivalently, we seek five ordered
nonzero-label blocks of lengths `2,2,2,p,q`; the first entry of each block is
its difference from the hub, and consecutive absolute differences inside all
blocks complete the same exact range.

The following existing repository files were deliberately used as context:

1. `runtime/spider_universal_first_campaign/five_arm_hub_zero_followup.md`
   supplied the exact pinned target, the first-round finite-search boundary,
   and the recommendation to isolate this family.
2. `problems/spider_six_arm_universal/literature.md` supplied the campaign's
   provisional literature boundary.
3. `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/UniformTwoRoute.lean`
   supplied one exact ground certificate and confirmed the hub-first,
   contiguous-arm convention.  It is not used as evidence for this family.

No existing repository source or campaign file was edited by this node.

External resources deliberately inspected were Shan--Zhong's official arXiv
v2 record and HTML, the official Illinois State poster landing page, and Kyrie
Johnson's 2018 note
[Constructing Graceful Graphs by Extending Paths from Graceful Graphs](https://sites.math.duke.edu/~kjohnson/Extending%20paths%20from%20graceful%20graphs.pdf).
The last source was used only to audit a possible path-extension route: its
zero-attachment construction moves label `0` to the far endpoint and therefore
does not establish the original hub pin.  A locally present primary Bahls--Lake--
Wertheim PDF (`/tmp/bahls_spiders.pdf`, 502,126 bytes, SHA-256
`72b18f659409cc8290ca6b0beff20d359746a2e25005450bee0a6b7c930c2048`)
and its transient text extraction (SHA-256
`5afac160e609b517ee4adc6aa9240464be0cc81d6e443692aee962e1ae55226a`)
were also read for the near-uniform and extra-leg boundary.

## Outcome in one paragraph

I found a uniform six-edge gadget which reduces the entire family to an exact
two-path completion problem.  This is a proved reduction, not a search
observation.  For the first new slice `p=3`, it sharpens further to one compact
"one-outlier graceful path" conjecture.  A deterministic exact search found
that outlier path for every `7 <= q <= 5000`, with no cutoff, but this is still
not a proof.  A separate five-arm search produced strictly checked hub-zero
witnesses for all 841 sorted profiles with `p+q <= 60` (equivalently `M <= 66`),
again without proving the infinite family.  No counterexample was found.

## Proof-level result 1: a uniform short-arm gadget

For every `p,q >= 2`, assign the three two-edge arms, from the hub outward,

```text
[M,   1]
[M-2, 2]
[M-3, 3].
```

These six vertices are distinct.  Their six differences are

```text
{M,M-1} union {M-2,M-4} union {M-3,M-6}
  = {M,M-1,M-2,M-3,M-4,M-6}.
```

Consequently the unused labels and differences are exactly

```text
V_M = {4,5,...,M-4} union {M-1},
D_M = {1,2,...,M-7} union {M-5}.
```

Writing `n=p+q=M-6` makes the structure clearer:

```text
V_n = {4,5,...,n+2} union {n+5},
D_n = {1,2,...,n-1} union {n+1}.
```

Therefore the following statement is rigorously sufficient for the hub-zero
target:

> `C(p,q)`: the labels `V_n` can be partitioned into an ordered `p`-block and
> an ordered `q`-block such that, when each block is started at hub label `0`,
> their combined edge-difference multiset is `D_n`.

If `C(p,q)` holds, adjoining the three displayed two-edge blocks uses every
label and every difference in `1,...,M` exactly once, so it is a hub-zero
graceful labeling.  This implication is a direct set-complement proof.  It is
only a sufficient normal form: failure of `C(p,q)` would not imply that the
spider itself is a counterexample.

This reduction is useful because it removes three arms without leaving an
unstructured residue: the residual label set is one interval plus one outlier,
and the residual difference set has the same form.

## Proof-level result 2: `p=3` reduces to one outlier path

For `q >= 3`, set `M=q+9`.  In addition to the uniform short-arm gadget, assign
the three-edge arm

```text
[M-5, 4, M-4] = [q+4, 4, q+5].
```

Its differences are

```text
[q+4, q, q+1].
```

After these four arms, the unused label and difference sets are exactly

```text
labels      = {5,6,...,q+3} union {q+8},
differences = {1,2,...,q-1} union {q+2}.
```

Define `Q(q)` to be the following finite combinatorial statement:

> There is a permutation `A=(a_1,...,a_q)` of
> `{0,1,...,q-2} union {q+3}` such that `a_1=q-3` and
> `{|a_i-a_(i-1)| : 2 <= i <= q}={1,...,q-1}`.

If `Q(q)` holds, label the final `q`-arm by

```text
[a_1+5, a_2+5, ..., a_q+5].
```

Its hub edge is `a_1+5=q+2`, while translation preserves its internal
differences `1,...,q-1`.  Its labels are precisely the unused set above.
Thus the implication

```text
Q(q)  ==>  S(2,2,2,3,q) has a hub-zero graceful labeling
```

is proved.  The still-open part is existence of the outlier permutation.

### Conjecture isolated by this node

```text
Q(q) holds for every q >= 7.
```

The lower bound is genuine for this normal form: exhaustive finite search found
`Q(3)`, `Q(4)`, `Q(5)`, and `Q(6)` false.  This does **not** refute the four
spiders; each has a hub-zero labeling in a different normal form.

For completeness, the four exceptional spiders have the following small base
certificates.  In every row the first three arms are the uniform short-arm
gadget at `M=q+9`; the table lists only the final length-3 and length-`q`
blocks.  Direct sorting of their labels and differences with the gadget gives
the two exact ranges `1,...,M`.

| `q` | length-3 block | length-`q` block |
|---:|---|---|
| 3 | `[7,11,8]` | `[5,6,4]` |
| 4 | `[8,12,6]` | `[5,4,7,9]` |
| 5 | `[9,4,5]` | `[7,13,10,6,8]` |
| 6 | `[10,4,5]` | `[8,6,9,14,7,11]` |

The shape of `Q(q)` suggests a proof split into the four residue classes of
`q mod 4`, or an induction which inserts four labels while preserving the
prescribed first term.  I did not find or verify such an induction.

## One directly checked singleton

For `S(2,2,2,3,7)`, `M=16`, the following complete block decomposition is a
direct arithmetic certificate:

```text
[16,1]             differences [16,15]
[14,2]             differences [14,12]
[13,3]             differences [13,10]
[11,4,12]          differences [11,7,8]
[9,15,10,6,7,5,8] differences [9,6,5,4,1,2,3]
```

The displayed labels are exactly `1,...,16`, and the displayed differences are
exactly `1,...,16`.  With the common hub labeled `0`, this proves this one
singleton and nothing more.

Its translated outlier permutation is

```text
[4,10,5,1,2,0,3]
```

on `{0,1,2,3,4,5,10}`, starting at `4=q-3`, with internal differences
`6,5,4,1,2,3`.

## Checked finite evidence: all profiles through `p+q=60`

### Search and verification algorithm

I rebuilt the transient first-round C++17 hub-zero DFS and supplied exactly the
cases `(2,2,2,p,q)` with

```text
2 <= p <= q,
p + q <= 60.
```

There are exactly

```text
sum(n=4..60, floor(n/2)-1) = 841
```

such profiles.  The solver processes the arms shortest first.  Its state records
the current arm and depth, current label, unused-label bitset,
unused-difference bitset, and first labels needed for equal-arm symmetry.  From
current label `x`, it tries unused differences in descending order and both
signs, keeping `x +/- d` only when it is a still-unused in-range label.  Failed
states are memoized.  Completion is accepted only after a strict post-check
reconstructs the requested arm-length multiset, requires hub `0`, and verifies
the two exact ranges independently of the DFS's success flag.

This was a same-executable post-check, not an independently implemented
validator.  No witness corpus was retained.

### Bounds and results

The main sweep used:

```text
g++ -std=c++17 -O3 -pthread
--threads 20
--node-limit 2000000        per profile
--memo --memo-limit 500000  per profile
--symmetry
```

It returned 838 checked witnesses, three cutoffs, and zero completed failures.
The three cutoffs were rerun singly with `--node-limit 50000000` and
`--memo-limit 5000000`; all three produced checked witnesses:

| profile `(p,q)` | entered nodes | backtracks | memo hits | memo states |
|---|---:|---:|---:|---:|
| `(4,29)` | 2,391,394 | 2,391,344 | 901,799 | 1,489,545 |
| `(6,37)` | 2,185,611 | 2,185,551 | 766,535 | 1,419,016 |
| `(9,40)` | 12,287,287 | 12,287,221 | 4,458,864 | 5,000,000 |

Thus every one of the 841 profiles in the stated finite universe has a checked
positive witness.  This extends the family-specific checked edge bound from the
first campaign's `M <= 40` to `M <= 66`; it does not quantify over `M > 66`.

A broader performance probe through `p+q <= 80` had 1,521 profiles.  At the
two-million-node cap it returned 1,449 witnesses, 72 cutoffs, and zero completed
failures.  The three cutoffs inside `p+q <= 60` are resolved above; the broader
remaining cutoffs were not pursued.  They are search-order facts only.

### Exact transient tool facts

The successful sweep used these transient artifacts:

```text
/tmp/five_arm_ldf_source.cpp
  45,839 bytes
  sha256 ae05a72014510e0c90fdfca0d05709b7ecad9ccd3133c238b44de7a730230f48

/tmp/five_arm_ldf
  sha256 3c953d6c32c469a04b1f66fcf7fef1b3fbac1d2de0e4abac3679b38550b34ccb
```

A clean rebuild from the hashed source was byte-identical to the executable.
The compiler identified itself as `g++ (Ubuntu 15.2.0-16ubuntu1) 15.2.0`.
The host reported Linux `7.0.0-15-generic`, `x86_64`, and 8 online processors;
the search nevertheless used its explicit 20-worker setting.  Wall times from
the multithreaded producer are scheduling-sensitive and are not treated as
mathematical evidence.

## Checked finite evidence for the outlier-path conjecture

I wrote a separate 3,316-byte transient C++17 DFS for `Q(q)`.  It starts at
`q-3`, stores exact unused-label and unused-difference arrays, tries differences
`q-1,...,1` and signs `+1,-1`, and accepts only after re-enumerating the target
label set and all internal differences.  It used a limit of 5,000,000 entered
states per `q`.

| range | cases | checked positive | cutoff | completed failure | total entered nodes |
|---|---:|---:|---:|---:|---:|
| `3 <= q <= 6` | 4 | 0 | 0 | 4 | 49 |
| `7 <= q <= 1000` | 994 | 994 | 0 | 0 | 5,761,426 |
| `1001 <= q <= 5000` | 4,000 | 4,000 | 0 | 0 | 33,342,770 |

The four small completed searches used respectively 2, 5, 10, and 32 entered
states.  The timed positive runs used about 1.11 seconds and 25.47 seconds of
single-core wall/user time respectively, with peak reported RSS below 4 MiB.
Those timings are telemetry, not proof.

The transient checker facts were:

```text
/tmp/s222pq_qpath.cpp
  3,316 bytes
  sha256 e43644c0e393e05adafdf6b78cdd2facad2c25a05c0d166e56e70acf350569cc

/tmp/s222pq_qpath
  sha256 07a847abbc8b3115cf8bc9858bf44f6cffa8e952e48115206d7ac06ae91e1bf9
```

This is strong conjecture-forming evidence for `Q(q)`, not a universal
certificate.  In particular, a deterministic DFS finding 4,994 witnesses does
not supply the missing induction.

## Literature boundary: ordinary gracefulness is not the pinned result

Shan and Zhong, *Graceful Labeling of Two Families of Spiders*,
[arXiv:2605.14295v2](https://arxiv.org/abs/2605.14295v2), was checked through
the official arXiv HTML and API on 2026-08-14.  Their Theorem 4 gives a
center-zero labeling when at most one leg is longer than two.  Their Theorem 5
proves ordinary gracefulness when all but at most three legs have length at
most two, so it includes `S(2,2,2,p,q)` as an ordinary graceful family.

The proof of Theorem 5 does not preserve the center-zero pin.  It gives the
two-long-arm path an alpha-labeling with the shared center initially labeled
`0`, gives the remaining one-long-arm spider a graceful labeling with center
`0`, and applies the Huang--Kotzig--Rosa amalgamation lemma.  The same paper
states explicitly that this construction labels the identified vertex by the
positive alpha index, and that after the operation the center is no longer
`0`.  Therefore Theorem 5 cannot be substituted for the campaign's
`FiveArmHubZeroPremise`.

An Illinois State University 2020 undergraduate-poster landing page by Emily
Gutzler and Lia Kaminsky, *Gracefully Labeling Spiders with all but at Most 2
Leg Lengths being at Most 2*, also reports ordinary gracefulness for this
shape.  Its abstract says center `0` for two base subgroups, then invokes the
Bahls--Lake--Wertheim attachment approach for the two-long-leg result; it does
not state that the final attachment preserves center `0`.  Only the official
landing-page abstract was available during this node, so it is corroborating
literature-discovery context, not proof authority.

Bahls--Lake--Wertheim's 2010 construction does give center `0` for an odd
number of near-uniform legs, but arbitrary `p,q` are outside that direct
formula.  Its ordinary path-attachment argument likewise does not by itself
establish the pinned family.

## Failures, non-results, and obstructions to tempting shortcuts

1. **No universal construction was found.**  Neither the 841-profile sweep nor
   the 4,994 outlier-path witnesses prove an infinite statement.
2. **The `Q(q)` normal form genuinely misses four bases.**  `Q(3)` through
   `Q(6)` completed with no solution, although their spiders are positive under
   other label layouts.  Any induction on `Q` should therefore start at `q=7`,
   not silently assume all small cases.
3. **Alpha-amalgamation loses precisely the required pin.**  It is an ordinary
   gracefulness proof for this family, not a hub-zero proof.
4. **Arm ordering materially affects search.**  An exploratory longest-arm-first
   variant was stopped after 400 of the 1,521 `p+q<=80` cases: at the same
   two-million-node cap it had only 164 witnesses and 236 cutoffs after about
   51.2 seconds.  This aborted traversal has no negative meaning.
5. **The fixed gadget is sufficient, not necessary.**  A proof that some
   `C(p,q)` fails would close only that construction branch, not the target.
6. **No counterexample was found.**  There is no UNSAT encoding, exhaustive
   universal search, independently replayed negative certificate, or other
   negative evidence in this node.

## Sharpened next proof nodes

The most useful next nodes are now small enough to state exactly:

1. Prove or refute `Q(q)` for all `q>=7`.  Extracting the deterministic
   witnesses by residue class modulo four and looking for a `q -> q+4`
   insertion is the highest-leverage step.  This would prove the infinite
   `S(2,2,2,3,q)` slice after four separately checked bases.
2. Formalize the uniform short-arm gadget and the implication
   `C(p,q) -> IsHubZeroGraceful S(2,2,2,p,q)`.  It is elementary exact-range
   arithmetic and would turn later path constructions into small typed inputs.
3. Generalize the outlier path to the exact two-block completion `C(p,q)` on
   `V_n,D_n`.  A useful constructor should accept the requested cut position
   `p`, rather than first building an uncut graceful path and hoping the reset
   edge works.
4. Preserve representative witnesses and validate them with a separate small
   checker in a future campaign node.  The aggregate same-binary telemetry here
   is suitable for discovery but not promotion.

### Sharpest exact successor obligation for machine routing

Suggested statement key:

```text
one-outlier-graceful-path-q-ge-7-v1
```

Exact predicate, with no asymptotic or search-language shorthand:

```text
For every natural q with 7 <= q, there exists a list A of length q such that
  A[0] = q-3,
  the multiset of entries of A is {0,1,...,q-2} union {q+3}, and
  the multiset {|A[i+1]-A[i]| : 0 <= i < q-1} is {1,2,...,q-1}.
```

The proved dependency edge exposed by this report is

```text
one-outlier-graceful-path-q-ge-7-v1
  + the four explicit q=3,4,5,6 base certificates
  + the uniform short-arm gadget
  ==> every S(2,2,2,3,q), q>=3, is hub-zero graceful.
```

The successor should request a symbolic construction or inductive proof, not
another increase of the finite DFS bound.  A broader parallel obligation is
`C(p,q)` as stated above, but it has two quantified parameters and is less
sharply isolated.

## Honest conclusion

`S(2,2,2,p,q)` is already known to be graceful in the ordinary, unpinned
sense, but the source construction loses hub label `0`.  This node did not
prove the pinned family.  It did replace the raw five-arm question with the
exact residual completion `C(p,q)`, isolate the compact conjecture `Q(q)` for
the `p=3` slice, check that conjecture through `q=5000`, and extend positive
hub-zero finite evidence to every sorted profile with total edge count at most
66.  All campaign claims remain unresolved and authority-inert.
