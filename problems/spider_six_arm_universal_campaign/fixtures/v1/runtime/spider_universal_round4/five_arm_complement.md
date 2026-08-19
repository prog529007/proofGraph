# Round-4 untrusted research node: five-arm hub-zero complement

Date: 2026-08-14 UTC

## Authority boundary

This is open-ended mathematical discovery output. It is not a Lean proof, a
ProofGraph evidence receipt, a validation or activation record, a closure, or
claim-status authority. Nothing in this report changes
`FiveArmHubZeroPremise` or the universal six-arm root. The construction below
is a paper-level proof with separately reported computational checks. Those
checks are bug-finding evidence, not the reason the quantified statements are
true.

The retained output of this node is exactly this Markdown report. All programs,
downloads, extracted text, and logs named below were transient files under
`/tmp`. This node did not edit source code, Lean, core ProofGraph files, or
project documentation.

## Outcome

There is a reusable exact construction on the requested literature complement.
Start with the alternating-extremes graceful path

```text
w_0,w_1,...,w_M = 0,M,1,M-1,2,M-2,...
```

and cut `w_1,...,w_M` into five segments. Reset every segment to the common
hub `0`. A simple map `T_M` on the four cut positions gives a necessary and
sufficient condition for this particular cut-and-reset labeling to remain
graceful: the cut set must be invariant under `T_M`. This is the main
proof-level result of the node.

Five explicit invariant cut cycles then prove five infinite hub-zero families
strictly inside the open complement. For odd `d` at the lower bounds stated
below, the sorted profiles are

```text
A  ((d+1)/2, d, d, d, d)                    d >= 5
B  ((d+1)/2, d, d, 2d, 3d)                  d >= 3
C  (d, d, (3d+1)/2, 2d, 3d)                 d >= 3
D  ((d+1)/2, d, d, 2d, 4d)                  d >= 3
E  (d, (3d+1)/2, 2d, 3d, 3d)                d >= 3.
```

Every one has all arms at least two and satisfies
`a4 >= a0+2` and `a3 >= 3`. Thus none is being counted through the already
covered near-uniform or `(2,2,2,2,L)` regions.

This is not a proof of the full complement. The invariant-cut condition is an
iff statement only for this one Walecki cut-and-reset template, not a necessary
condition for hub-zero gracefulness in general. No spider counterexample was
found.

## Exact target and local context

The campaign target is a sorted five-arm spider

```text
2 <= a0 <= a1 <= a2 <= a3 <= a4,
M = a0+a1+a2+a3+a4,
```

with a hub-first certificate whose head is `0`, whose labels are exactly
`0,...,M`, and whose edge differences are exactly `1,...,M`. The exact open
literature complement routed to this node is

```text
a4 >= a0 + 2  and  a3 >= 3.
```

The following repository files were read as context. They are not independent
authority for the new construction.

| Path | Bytes | SHA-256 |
|---|---:|---|
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/HubZeroReduction.lean` | 7,937 | `6e310ff58011759017aae450d97c9679c821724c151d74e708295311935350d1` |
| `spider_pack/lean/ProofGraphSpiders/Spider.lean` | 11,199 | `42998951f476e63ba48f36b01a61e7eb09067b95498e421bb20a1bd7ac2b1718` |
| `runtime/spider_universal_first_campaign/five_arm_hub_zero_followup.md` | 13,104 | `095c5a9fc7f9a022d40be6679ec1ab35d15abd7ac09c0b6f1cbb7ecfa896d5a8` |
| `runtime/spider_universal_round2/five_arm_literature_verification.md` | 15,618 | `e23852fe2a3ef87e519b657034f22bfae81eed45a24897354615d053cc7e64f5` |
| `runtime/spider_universal_round2/residual_s222pq.md` | 17,656 | `705d7b26b92071a1afb0d1916d014836d5ee39f3694af4ffad7a7d96f11d6800` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/OneOutlierQ.lean` | 34,513 | `959ec5a66247253da1456eb2ab8b5d817c429b6198d36d3777e76c30a02de203` |
| `problems/spider_six_arm_universal/literature.md` | 1,331 | `ee62658a34ecf5d02d71197e9dd49aaf841d41087abe1f1d70fdb0b8e772bcb4` |

The residual `C(p,q)` and endpoint-ten work was inspected only to avoid
duplicating its scope. No premise or formula from either route is used below.

## Primary-source boundary audit

I independently fetched and read these primary PDFs on 2026-08-14:

1. Patrick Bahls, Sara Lake, and Andrew Wertheim, *Gracefulness of families of
   spiders*, Involve 3 (2010), 241--247,
   [publisher PDF](https://msp.org/involve/2010/3-3/involve-v3-n3-p01-p.pdf):
   502,126 bytes, SHA-256
   `72b18f659409cc8290ca6b0beff20d359746a2e25005450bee0a6b7c930c2048`.
   Its odd-leg construction confirms the hub-zero near-uniform region.
2. Songling Shan and Yucheng Zhong, *Graceful Labeling of Two Families of
   Spiders*, [arXiv:2605.14295v2](https://arxiv.org/pdf/2605.14295v2):
   381,044 bytes, SHA-256
   `ff93c4587735be31f7339e17b5c7472696b83ec1bf852c807ec07d7a376fe36f`.
   Theorem 4 confirms the center-zero `(2,2,2,2,L)` intersection.
3. Bogdan Dumitru and Mihai Nacu, *Alternating Extremes in Graceful Labelings
   of Full Binary Trees and Spider Trees*,
   [arXiv:2607.12597v2](https://arxiv.org/pdf/2607.12597v2): 280,361 bytes,
   SHA-256
   `5a0fe30a75da574505cffbb2723cd84f9e7ea6768e095c25b8a8bb70c1b4760f`.
   Proposition 3.8 confirms why the hub-zero five-arm statement is the relevant
   input to the six-arm route.

`pdftotext -layout` produced transient extractions of respectively 29,660,
48,543, and 38,905 bytes with SHA-256 values
`5afac160e609b517ee4adc6aa9240464be0cc81d6e443692aee962e1ae55226a`,
`6ac3cbbcc7eef724d2cdaa449aee01f49ff45553229a73c822d91a8f534bf06b`,
and `5d5a5153c467966d22381e77fa1a84801603b2d34d3439a562d4100ff95c13c5`.

The new invariant-cut proof does not depend on a theorem from these papers; it
is checked directly below. Searches for graceful-permutation and
alternating-extremes spider constructions did not locate this exact cut-set
criterion. That is not a claim of novelty or a complete literature review.

## Main proof-level lemma: invariant Walecki cuts

Let `M` admit four strict cut positions

```text
0 < c1 < c2 < c3 < c4 < M,
C = {c1,c2,c3,c4}.
```

Define, for `0 <= j <= M`,

```text
w_j = j/2                 if j is even,
w_j = M-(j-1)/2           if j is odd.
```

All divisions displayed in parity branches are exact integer divisions. Thus

```text
(w_0,w_1,...,w_M) = (0,M,1,M-1,2,M-2,...).
```

The even-index entries are the low labels in increasing order and the
odd-index entries are the high labels in decreasing order, so this list is a
permutation of `0,...,M`. For every `1 <= j <= M`, direct parity arithmetic
gives

```text
|w_j-w_(j-1)| = M-j+1.
```

Hence the uncut list is a graceful path from `0`, with differences
`M,M-1,...,1`.

Put `c0=0` and `c5=M`, and form five nonempty blocks

```text
B_i = (w_(c_(i-1)+1), ..., w_(c_i)),   i=1,...,5.
```

Attach every `B_i` outward from the same hub labeled `0`. The five arm lengths
in this temporary order are

```text
c1, c2-c1, c3-c2, c4-c3, M-c4.
```

This operation keeps every path edge except the four edges crossing a cut.
At a cut `c`, it removes the path difference

```text
|w_(c+1)-w_c| = M-c
```

and adds the reset hub-edge difference

```text
|w_(c+1)-0| = w_(c+1).
```

Define the cut-index map exactly by

```text
T_M(c) = M-w_(c+1)
       = c/2                 if c is even,
       = M-(c+1)/2           if c is odd.
```

Therefore the four removed differences and the four added differences are

```text
R = {M-c : c in C},
S = {M-T_M(c) : c in C}.
```

The original path differences were distinct, and the four new hub differences
are distinct because the `w_j` are distinct. The reset labeling has every
difference `1,...,M` exactly once if and only if `S=R`. Since
`x -> M-x` is injective on the relevant cut-index range, this is equivalent to

```text
T_M(C) = C
```

as equality of sets. This is set invariance, not the assertion that every cut
is pointwise fixed. Indeed, the corollaries below use nontrivial three- and
four-cycles.

This proves both directions for the specified Walecki cut-and-reset labeling.
The forward direction is not a statement about all possible labelings of the
same spider.

### Exact mapping to the campaign representation

The five blocks can be permuted as whole blocks into nondecreasing arm-length
order. Put the single hub `0` first, followed by each reordered block in its
outward order. The resulting list contains exactly `0,...,M`. Under
`FiveArmSpider.edges`, each block start is joined to numeric vertex `0`, each
later member is joined to its predecessor in the same block, and there is no
edge between adjacent blocks in the certificate list. Thus whole-block
permutation preserves the difference multiset proved above. If all five gap
lengths are at least two, this is exactly a paper-level witness for
`IsHubZeroGraceful`, including both `ExactRange` obligations.

## Five infinite complement corollaries

In every row below, `d` is odd. The “raw gaps” are the five segment lengths in
Walecki path order. “Sorted block order” gives the one-based order in which
`B_1,...,B_5` are placed after the hub to match the displayed sorted profile.

| Family | `M` | Cut set `C` | Actual `T_M` cycles | Raw gaps | Sorted block order | Sorted profile |
|---|---|---|---|---|---|---|
| A | `(9d+1)/2` | `{d,2d,3d,4d}` | `d -> 4d -> 2d -> d`; `3d` fixed | `(d,d,d,d,(d+1)/2)` | `(5,1,2,3,4)` | `((d+1)/2,d,d,d,d)` |
| B | `(15d+1)/2` | `{d,2d,4d,7d}` | `d -> 7d -> 4d -> 2d -> d` | `(d,d,2d,3d,(d+1)/2)` | `(5,1,2,3,4)` | `((d+1)/2,d,d,2d,3d)` |
| C | `(17d+1)/2` | `{3d,5d,6d,7d}` | `3d -> 7d -> 5d -> 6d -> 3d` | `(3d,2d,d,d,(3d+1)/2)` | `(3,4,5,2,1)` | `(d,d,(3d+1)/2,2d,3d)` |
| D | `(17d+1)/2` | `{d,2d,4d,8d}` | `d -> 8d -> 4d -> 2d -> d` | `(d,d,2d,4d,(d+1)/2)` | `(5,1,2,3,4)` | `((d+1)/2,d,d,2d,4d)` |
| E | `(21d+1)/2` | `{3d,6d,7d,9d}` | `3d -> 9d -> 6d -> 3d`; `7d` fixed | `(3d,3d,d,2d,(3d+1)/2)` | `(3,5,4,1,2)` | `(d,(3d+1)/2,2d,3d,3d)` |

The cycle identities are direct substitutions into the two parity branches of
`T_M`. For example, in Family B,

```text
T_M(d)=7d,  T_M(7d)=4d,  T_M(4d)=2d,  T_M(2d)=d.
```

The other rows are verified by the actual cycles displayed in the table; no
claim that `T_M` is an involution is used.

The profile sums agree with `M`:

```text
A: 4d+(d+1)/2       = (9d+1)/2
B: 7d+(d+1)/2       = (15d+1)/2
C: 7d+(3d+1)/2      = (17d+1)/2
D: 8d+(d+1)/2       = (17d+1)/2
E: 9d+(3d+1)/2      = (21d+1)/2.
```

For odd `d>=3`, the half-integral-looking terms are integers, the displayed
orders are nondecreasing, and every arm is at least two. Family A at `d=3` is
the already covered near-uniform profile `(2,3,3,3,3)`; taking odd `d>=5`
gives

```text
a4-a0 = (d-1)/2 >= 2,   a3=d>=3.
```

For Families B--E, odd `d>=3` gives respectively

```text
B: a4-a0=(5d-1)/2,  a3=2d;
C: a4-a0=2d,        a3=2d;
D: a4-a0=(7d-1)/2,  a3=2d;
E: a4-a0=2d,        a3=3d.
```

All are therefore in the exact requested complement. In particular `a3>=3`
also rules out `(2,2,2,2,L)`.

### One complete ground instance

Family A at `d=5` has `M=23`, cuts `(5,10,15,20)`, and sorted profile
`(3,5,5,5,5)`. In campaign block order its non-hub labels are

```text
[13,11,12]
[23,1,22,2,21]
[3,20,4,19,5]
[18,6,17,7,16]
[8,15,9,14,10].
```

Starting each row at hub `0`, the row differences are

```text
[13,2,1]
[23,22,21,20,19]
[3,17,16,15,14]
[18,12,11,10,9]
[8,7,6,5,4].
```

The labels are exactly `1,...,23` and the differences are exactly
`1,...,23`. Prefixing the blocks by the common hub label `0` is a direct
certificate for this singleton and illustrates the general proof.

## Falsification boundary of the template

The invariant criterion is deliberately not generalized into a claim about all
five-arm spiders. At `M=14`, the map on cut positions `1,...,13` has exactly
the cycles

```text
(1,13,7,10,5,11,8,4,2),  (3,12,6),  (9).
```

An invariant four-element cut set must be a union of whole cycles. The only
possibility is therefore

```text
C={3,6,9,12},
```

whose gap multiset is `(2,3,3,3,3)`. Consequently no ordering of the
complement profile `(2,2,3,3,4)` can be obtained by this Walecki cut template.
That is an exact obstruction to the template, not to hub-zero gracefulness.

Indeed, the same spider has the direct hub-zero blocks

```text
[14,1]       differences [14,13]
[12,2]       differences [12,10]
[11,3,10]    differences [11,8,7]
[9,13,8]     differences [9,4,5]
[6,5,7,4]    differences [6,1,2,3].
```

Both unions are the exact required ranges. This positive certificate sharply
separates failure of the invariant-cut ansatz from a counterexample to
`FiveArmHubZeroPremise`.

## Transient computation and independent checks

### Walecki verifier

The transient Python 3.14.4 program

```text
/tmp/five_arm_complement_walecki.py
  6,473 bytes
  sha256 ac28d3345cd89e7d9bdd95949b2d83b60508a50bcf44707350894e4834f8678d
```

implemented two separate checks for a cut set:

1. evaluate `T_M` and compare `T_M(C)` with `C`; and
2. independently build all five reset blocks, reconstruct every label and
   every hub/internal edge difference, and compare the sorted lists with the
   two exact ranges.

The command

```text
python3 /tmp/five_arm_complement_walecki.py \
  --exhaustive-max-M 50 --family-max-d 2001
```

enumerated every four-cut subset for every campaign-relevant total
`10 <= M <= 50`: 2,118,634 cut sets. The invariant criterion and direct exact
checker each accepted 13, with zero mismatches and no cutoff. This exhaustive
check concerns the finite Walecki template only; it is not an exhaustive
spider search.

The same run checked all five symbolic families for every odd
`3 <= d <= 2001`, 5,000 instances. There were zero construction failures.
After excluding Family A's already covered `d=3` case, all 4,999 claimed
complement instances also passed the sortedness, sum, minimum-arm, and exact
complement predicates. Separate `d=9999` spot checks passed for all five
families, up to `M=104,990`.

The 1,732-byte JSON output had SHA-256
`f2fad0686555367e0a54db3fa5ac3827e753e4705da8e325ce5d98f1ca13b0f8`.
Its deterministic internal record stream had SHA-256
`ee6664eaab99c8b5f145b9fd92717b05a6fca9bbbd090d8404d89cb157c006e0`.
These hashes are self-reported telemetry, not execution receipts.

### Boundary-certificate producer

For the `(2,2,3,3,4)` falsification boundary, I reused the pre-existing
transient first-round C++ producer only to propose a positive witness:

```text
/tmp/five_arm_ldf_source.cpp
  45,839 bytes
  sha256 ae05a72014510e0c90fdfca0d05709b7ecad9ccd3133c238b44de7a730230f48

/tmp/five_arm_ldf
  123,808 bytes
  sha256 3c953d6c32c469a04b1f66fcf7fef1b3fbac1d2de0e4abac3679b38550b34ccb
```

The exact invocation was

```text
/tmp/five_arm_ldf --case 2,2,3,3,4 --threads 1 \
  --node-limit 1000000 --memo --symmetry --print-solution
```

It found the displayed witness after 65 entered nodes, with no cutoff. Its
548-byte captured output had SHA-256
`8872b6d11ed150b0828bc44a7dc88bfb105fedbe7a3e7816b00fc2c4fd81ee1d`.
The Python verifier then checked the proposed blocks independently against both
exact ranges. The certificate is also small enough for the displayed arithmetic
to be checked directly; the producer's success flag is not being treated as
proof.

The host reported Linux `7.0.0-15-generic`, `x86_64`. Source fetching used
curl 8.18.0; text extraction used Poppler `pdftotext` 26.01.0. No search ran
past a stated node limit, and `NODE_LIMIT` was not interpreted as negative
evidence.

## What is proved, computed, and still open

Paper-level proof in this report:

- the alternating-extremes list is a graceful path;
- the exact iff criterion `T_M(C)=C` for its five-segment reset labeling;
- the graph/list bridge under whole-arm permutation;
- all five symbolic cut cycles and their resulting sorted profiles;
- the sums, order bounds, minimum-arm bounds, and complement membership; and
- the exact `M=14` obstruction to this template plus the displayed positive
  certificate for `(2,2,3,3,4)`.

Computation only:

- exhaustive agreement of the criterion and direct constructor through
  `M=50`;
- 5,000 bounded symbolic-family replays and five large spot checks; and
- use of a DFS producer to discover the small boundary certificate.

Still open:

- all complement profiles outside the proved families and other instances of
  the general invariant criterion;
- whether other graceful path permutations give denser cut families;
- a Lean proof against `ExactRange` and the numeric `FiveArmSpider.edges`;
- the universal `FiveArmHubZeroPremise`; and
- the universal six-arm root.

The construction is independent of the active `C(p,q)` and endpoint-ten
routes. Some individual profiles may intersect already solved slices, but no
result from those routes is an input here.

## Precise promotion and successor plan

The highest-leverage formal successor is the general lemma, not five unrelated
certificate formulas.

1. Define `waleckiLabel M j`, a four-cut structure with strict bounds, the five
   segment blocks, and `waleckiCutMap M c = M-waleckiLabel M (c+1)`.
2. Prove the Walecki label permutation and
   `absDiff w_j w_(j-1)=M-j+1`.
3. Prove the exact removed-versus-added difference decomposition and export
   an iff theorem for `T_M(C)=C`.
4. Prove a block-permutation bridge into the deterministic
   `FiveArmSpider.edges` layout and `IsHubZeroGraceful`.
5. Add the five odd-`d` cycle corollaries, with Family A restricted to
   `d>=5` for the new complement claim and B--E to `d>=3`.
6. Ground-audit at least `(3,5,5,5,5)`, `(2,3,3,6,9)`,
   `(3,3,5,6,9)`, `(2,3,3,6,12)`, and `(3,5,6,9,9)`, one from each
   family, and require `#print axioms` on exported results.
7. Only after independent review should evidence be routed to exact subfamily
   claims. It must not close the universal premise.

For discovery, classify short invariant orbits of `T_M` and try other graceful
path permutations whose cut replacements can be characterized just as
exactly. The `(2,2,3,3,4)` boundary shows why this should remain one branch in
the discovery graph rather than a universal worker contract.

## Honest conclusion

The open five-arm complement now has a concrete reusable proof object: an
exact invariant-cut criterion for turning one graceful path into five
hub-zero arms. Five explicit cycles yield five new infinite hub-zero families
inside the requested complement. This is meaningful progress but sparse
coverage, not the universal result. No counterexample to
`FiveArmHubZeroPremise` was found, and no authority or claim status has been
created.
