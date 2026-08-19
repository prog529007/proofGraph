# Round-9 untrusted discovery node: a second even-threshold refresh ray

Date: 2026-08-15 UTC

## Authority boundary and exact result

This file is authority-inert, free-form mathematical discovery output.  It is
not a Lean theorem, a ProofGraph evidence or validation receipt, an
activation, a closure, or a claim-status update.  This worker created no
ProofGraph records and edited no core, Lean, test, typed-frontier, campaign,
or documentation file.

```text
authority=false
claim_status=null
proofgraph_records=0
proofgraph_attempts=0
```

The exact inherited chosen frontier is

```text
R minus (F union E union G union H).
```

Here `R` is the sorted five-arm residual, `F` and `E` are the two alpha-zipper
families, and `G` and `H` are the odd-base and even-base complement-refresh
rays.  All five family predicates below are positive mathematical
definitions.  Absence of a witness is never treated as evidence of
successor membership.

The new family is

```text
K_t = sort(2+2t, 2+2t, 4+2t, 4+2t, 18+t),   t >= 0.      (1)
```

It is obtained by repeatedly applying the already proved nine-vertex
complement refresh to a different all-even alpha cover at the sharp total-30
threshold.  This report proves at paper level that

```text
K subset R,
K intersection F = empty,
K intersection E = empty,
K intersection G = empty,
K intersection H = empty.                               (2)
```

Consequently every `K_t` lies in the exact inherited chosen frontier, and the
new symbolic successor on the TopFive sufficient route is

```text
R minus (F union E union G union H union K).              (3)
```

This is a strict subtraction: a full certificate for
`K_0=(2,2,4,4,18)` is displayed below.  It is not an exhaustion theorem.
Nothing in this report proves (3), all of `R`, `FiveArmHubZeroPremise`, or the
universal six-arm graceful-spider root.

## Frozen context and reconstructed predicates

The following project artifacts were read as mathematical context.  Their
byte identities were recomputed before the argument and telemetry in this
report.

| Path | Bytes | SHA-256 |
|---|---:|---|
| `runtime/spider_universal_round5/five_arm_core_frontier.md` | 21,094 | `f4c50273b8ef125fcadb39002a312a94cdfdf482d35d5a09d1608e7fae49d50e` |
| `runtime/spider_universal_round6/topfive_recurrence.md` | 15,481 | `a7a281f2f7ff94538049cdf2bfecc241e9545e334515c907a0be49eb3bc740c7` |
| `runtime/spider_universal_round7/topfive_successor_search.md` | 14,990 | `56240e2d3e9e347332ea637459d35880af6268f5ca20c0f12bd5d643429238c2` |
| `runtime/spider_universal_round7/topfive_structural_attack.md` | 18,206 | `803b6e0f071b4ac1127f8be0a47924f147f561d615b7bceaa7cbbd40bd0f06f3` |
| `runtime/spider_universal_round8/topfive_successor_discovery.md` | 23,147 | `8f95e04e2837adb30e042e1c4d1bb86042ede2b060da82ee05ee6edddb185d42` |
| `runtime/spider_universal_round8/topfive_frontier.scope.json` | 11,397 | `6db7c8959a7ca3a659d94e036a8cd3e1d5046078be4a0e73d9023325724eb782` |
| `src/proofgraph_spider_universal_round8/frontier.py` | 50,128 | `fbdac25de44b8a7e96ea38f277d20ddfd31275eb8d5c0fe71a7c372de5e799b9` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFivePathCover.lean` | 16,044 | `6351f068b77dd4daa7b808862c50103268fa4ee717e9f4e024bd582d53bac224` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveComplementRefresh.lean` | 54,088 | `9a4bb9afdfb7b922c3b7c94c41b444a2001fd755cb5348961235191ee24831c6` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveComplementRefreshAudit.lean` | 4,423 | `a1403d83c1bb83e60f8e95a49a4c604f07c1c5d949a0d2f607e9284800945256` |

For a sorted profile write

```text
2 <= a0 <= a1 <= a2 <= a3 <= a4,
M = a0+a1+a2+a3+a4.
```

The broad and exact residuals are

```text
R0 := a2 >= 3 and a4 >= a0+2,
R  := R0 minus A minus B minus C minus D minus E_W,       (4)
```

where, for odd `d`, the already formalized Walecki shapes and their exact
lower bounds are

```text
A   ((d+1)/2,d,d,d,d),                   d>=5,
B   ((d+1)/2,d,d,2d,3d),                 d>=3,
C   (d,d,(3d+1)/2,2d,3d),                d>=3,
D   ((d+1)/2,d,d,2d,4d),                 d>=3,
E_W (d,(3d+1)/2,2d,3d,3d),               d>=3.           (5)
```

`TopFivePathCover(a)` means five ordered blocks of lengths `a_i`, using the
labels `1,...,M` exactly once, whose heads are exactly `M-4,...,M` and whose
within-block differences are exactly `1,...,M-5`.  The frozen Lean bridge
turns supplied data with these fields into a hub-zero graceful labeling.  It
does not by itself prove the new base certificate below.

The exact inherited positive families are as follows.

* `F` is the closure of ordered state
  `a=(2,4,6,8,11), h=(15,13,12,14,11), c=15` under any
  finite word of alpha updates

  ```text
  a_i' = a_i+2h_i,
  h_i' = h_i,
  h_j' = h_j+h_i for j != i,
  c'   = c+h_i,
  ```

  with the arm vector sorted only when naming a profile.
* `E` is the same alpha closure from
  `a=(2,4,6,8,10), h=(13,11,15,14,12), c=15`.
* `G_s=sort(2+2s,4+2s,6+2s,8+2s,11+s)` for `s>=0`.
* `H_s=sort(2+2s,4+s,6+2s,8+2s,10+2s)` for `s>=0`.

These are the predicates used in (2), not bounded approximations to them.
The certificate semantics are likewise extensional: the complete blocks,
not a solver status or a missing family witness, carry the positive TopFive
claim.

## Exact threshold base

The following blocks form an alpha TopFive cover for `(2,2,4,4,18)` at total
`M=30` and cut `c=15`:

```text
[27,3]
[26,1]
[29,6,24,2]
[28,7,23,4]
[30,15,16,14,17,13,18,12,19,11,20,10,21,9,22,8,25,5]. (6)
```

Their difference rows are

```text
[24]
[25]
[23,18,22]
[21,16,19]
[15,1,2,3,4,5,6,7,8,9,10,11,12,13,14,17,20].          (7)
```

The flattened labels in (6) are exactly `1,...,30`; its five heads are
exactly `26,...,30`; and the flattened differences in (7) are exactly
`1,...,25`.  Every internal edge crosses cut 15.  The path leaves, in their
displayed identities, are

```text
(3,1,2,4,5).                                             (8)
```

Thus the first four paths have leaves exactly `{1,2,3,4}` and the last path
is the unique unextended path in the refresh below.  The low alpha seam
vector is `(13,15,14,12,11)`, an additional transcription check but not a
hypothesis of complement refresh.

Joining entries with commas and blocks with `|`, without spaces or terminal
newline, gives

```text
27,3|26,1|29,6,24,2|28,7,23,4|30,15,16,14,17,13,18,12,19,11,20,10,21,9,22,8,25,5
certificate_sha256=b0ae9215440ce3258617a207ad891f7ef0933d7871ad5e39fce20e9e3eb8a484
```

This displayed certificate, rather than the search process described later,
is a direct paper proof of the base's TopFive fields.

## Complement refresh and the family `K`

For completeness, let `B_0,...,B_4` be a TopFive cover at total `M`, with
heads `r_i` and leaves `z_i`, and suppose four path identities `I` have

```text
{z_i : i in I} = {1,2,3,4}.                              (9)
```

Put `phi(x)=M+5-x`.  On a distinguished path replace the old block by

```text
[r_i+9, phi(r_i), ..., phi(z_i), z_i],
```

and on the remaining path omit the final `z_i`.  The labels partition as

```text
{1,2,3,4}, {5,...,M+4}, {M+5,...,M+9}.
```

Reflection preserves old differences `1,...,M-5`.  If
`r=M-4+j`, the five head seams are `M-4+2j`, and if
`z=1,2,3,4`, the four tail seams are `M+5-2z`.  The nine seams therefore
partition `M-4,...,M+4`.  The new heads are the top five labels.  This proves
every TopFive field at total `M+9`.

The four distinguished paths still end in the literal values `1,2,3,4`, so
the construction repeats with no new existence hypothesis.  Applied to (6)
with path identities `I={0,1,2,3}`, each refresh adds two vertices to the
first four paths and one to the fifth.  After `t` repetitions the raw ordered
lengths are

```text
(2+2t,2+2t,4+2t,4+2t,18+t),                             (10)
```

and the total is `N_t=30+9t`.  Sorting whole blocks establishes a TopFive
cover for (1).  Since the totals are pairwise distinct, `K` is infinite.

The generic complement-refresh construction has already been formalized and
audited in the frozen Lean files listed above.  This report supplies a new
base and application only at paper level; it does not claim that (6) or the
resulting `K` theorem is present in Lean.

## Exact containment in `R`

Let

```text
p_t=2+2t, q_t=4+2t, r_t=18+t.
```

The only raw slots that can be below four are the two `p_t` slots; both
`q_t` slots and the `r_t` slot are at least four.  Hence the third sorted
coordinate is at least four.  The raw multiset also contains both `p_t` and
`q_t=p_t+2`, so its maximum minus minimum is at least two.  Every `K_t`
therefore satisfies both conditions in `R0`.

The first four raw coordinates are even, while `r_t` is odd exactly when `t`
is odd.  Thus `K_t` has either zero or one odd arm.  For odd `d`, the five
Walecki shapes in (5) have respectively 4 or 5, 3 or 4, 3 or 4, 2 or 3, and
3 or 4 odd arms.  No `K_t` is a Walecki profile, proving

```text
K subset R.                                              (11)
```

Parity is used here only against the exact Walecki shapes, not as a negative
witness for any discovery family.

## Exact separation from `F` and `E`

The proof uses the inherited raw alpha recurrence rather than bounded word
generation.  At a predecessor of total `P`, suppose path identity `i` is the
last alpha generator, its old length is `b_i`, and its resulting length is
`A_i`.  The frozen invariant and forced alpha cut give

```text
F: A_i=P+k_i, k=(1,-1,-1,5,2),
E: A_i=P+k_i, k=(-2,-4,6,6,4).
```

If the final total is `N`, then

```text
b_i = 2A_i-k_i-N.                                        (12)
```

Every predecessor arm has length at least two.  If `L` is the largest final
coordinate, a necessary condition for a nonbase family member is therefore

```text
F: 2L+1-N >= 2,
E: 2L+4-N >= 2.                                          (13)
```

This upper bound is independent of how sorted final arms are assigned back
to path identities.

Every member of `F` has exactly one odd arm.  Hence parity immediately
excludes `K_t` for even `t`.  For odd `t>=1`, put

```text
L_t=max(18+t,4+2t), N_t=30+9t.
```

When `1<=t<=14`, the `F` left side in (13) is
`7-7t<=0`; when `t>=15`, it is `-21-5t`.  Both are below two.  Thus no odd
`K_t` is a nonbase member of `F`; its base has total 31 and is not a `K_t`.
Consequently `K intersection F` is empty.

Every member of `E` is all-even, so parity excludes odd `t`.  At `t=0`, the
only `E` profile of total 30 is its base `(2,4,6,8,10)`, unequal to
`K_0=(2,2,4,4,18)`, because every alpha update strictly increases total.
For even `t>=2`, the `E` left side in (13) is `10-7t<=-4` when `t<=14`, and
`-18-5t` when `t>=16`.  Hence it too is below two.  This proves

```text
K intersection F = empty,
K intersection E = empty.                               (14)
```

The base cases are handled separately because (12) describes a last update
and cannot be applied to a word of length zero.

## Exact separation from `G` and `H`

Every `G_s` has total `31+9s`, whereas every `K_t` has total `30+9t`.
Equality would require `9(t-s)=1`, impossible over the integers.  Therefore

```text
K intersection G = empty.                               (15)
```

Every `H_s` has total `30+9s`.  If `K_t=H_s` as sorted multisets, equality
of totals first forces `t=s`.  Sorting preserves the sum of squared
coordinates.  At this common parameter, the two squared sums are

```text
K: 17t^2+84t+364,
H: 17t^2+112t+220.
```

Their difference is `4(36-7t)`, which cannot vanish for an integer `t`.
Thus

```text
K intersection H = empty.                               (16)
```

Equations (11), (14), (15), and (16) prove (2) symbolically.  No finite
search or missing typed witness is used in place of these set-theoretic
arguments.

## First refreshed certificates

One refresh of (6) gives raw and sorted length profile `(4,4,6,6,19)` at
total 39:

```text
36,8,32,3|35,9,34,1|38,6,29,11,33,2|37,7,28,12,31,4|39,5,20,19,21,18,22,17,23,16,24,15,25,14,26,13,27,10,30
certificate_sha256=fdbe000b2ec125166ec01f9a40962d10109151636004c8c2a9681a704927a490
```

Two refreshes give raw and sorted length profile `(6,6,8,8,20)` at total
48:

```text
45,8,36,12,41,3|44,9,35,10,43,1|47,6,38,15,33,11,42,2|46,7,37,16,32,13,40,4|48,5,39,24,25,23,26,22,27,21,28,20,29,19,30,18,31,17,34,14
certificate_sha256=00e7894a9b168e1ab92fc6ec7418fe75a3573845a0a70d5e04115a730b5a2741
```

These finite instances check the boundary between the new base and the
generic recurrence.  The quantified result rests on the symbolic refresh
argument, not on iteration count.

## Independent checking and falsification telemetry

A standalone Python checker independently replayed the base and refresh; it
imports no project module.  For every `t=0,...,1000`, it checks the exact raw
lengths, total, label interval, top-five head set, internal-difference
interval, preserved leaf set, residual inequalities, and parity count.  It
also generates both alpha families through exact word depth seven and checks
zero bounded intersections with `K_0,...,K_1000`, `G_0,...,G_1000`, and
`H_0,...,H_1000`.

Each summary row has exactly seven keys: `M`, `certificate_sha256`, `heads`,
`leaves`, `ordered_lengths`, `profile`, and `t`.  Rows are serialized with
`json.dumps(sort_keys=True,separators=(",",":"),ensure_ascii=True)`, joined
by one newline byte with no terminal newline, and hashed as UTF-8.  The
complete replay source is:

```python
from collections import Counter
from hashlib import sha256
import json

BASE = (
    (27, 3),
    (26, 1),
    (29, 6, 24, 2),
    (28, 7, 23, 4),
    (30, 15, 16, 14, 17, 13, 18, 12, 19, 11, 20, 10, 21, 9, 22, 8, 25, 5),
)
T0_HASH = "b0ae9215440ce3258617a207ad891f7ef0933d7871ad5e39fce20e9e3eb8a484"
T1_HASH = "fdbe000b2ec125166ec01f9a40962d10109151636004c8c2a9681a704927a490"
T2_HASH = "00e7894a9b168e1ab92fc6ec7418fe75a3573845a0a70d5e04115a730b5a2741"


def certificate(blocks):
    return "|".join(",".join(map(str, block)) for block in blocks)


def inspect(blocks):
    total = sum(map(len, blocks))
    labels = [x for block in blocks for x in block]
    heads = tuple(block[0] for block in blocks)
    leaves = tuple(block[-1] for block in blocks)
    diffs = [abs(x - y) for block in blocks for x, y in zip(block, block[1:])]
    assert sorted(labels) == list(range(1, total + 1))
    assert sorted(heads) == list(range(total - 4, total + 1))
    assert sorted(diffs) == list(range(1, total - 4))
    return total, tuple(map(len, blocks)), heads, leaves


def refresh(blocks, rotate_heads=0, rotate_tails=0):
    total = sum(map(len, blocks))
    phi = lambda x: total + 5 - x
    heads = [block[0] + 9 for block in blocks]
    heads = heads[rotate_heads:] + heads[:rotate_heads]
    selected = [i for i, block in enumerate(blocks) if block[-1] in {1, 2, 3, 4}]
    tails = [blocks[i][-1] for i in selected]
    tails = tails[rotate_tails:] + tails[:rotate_tails]
    tail_for = dict(zip(selected, tails))
    return tuple(
        tuple([heads[i], *(phi(x) for x in block)] + ([tail_for[i]] if i in tail_for else []))
        for i, block in enumerate(blocks)
    )


def multiset_defect(blocks):
    total = sum(map(len, blocks))
    actual = Counter(abs(x - y) for block in blocks for x, y in zip(block, block[1:]))
    expected = Counter(range(1, total - 4))
    return sorted((expected - actual).elements()), sorted((actual - expected).elements())


def alpha_profiles(base_arms, base_seams, base_cut, depth):
    levels = [{(base_arms, base_seams, base_cut)}]
    profiles = {tuple(sorted(base_arms))}
    for _ in range(depth):
        next_level = set()
        for arms, seams, cut in levels[-1]:
            for chosen in range(5):
                new_arms, new_seams = list(arms), list(seams)
                h = new_seams[chosen]
                new_arms[chosen] += 2*h
                for other in range(5):
                    if other != chosen:
                        new_seams[other] += h
                state = (tuple(new_arms), tuple(new_seams), cut+h)
                next_level.add(state)
                profiles.add(tuple(sorted(new_arms)))
        levels.append(next_level)
    return profiles, tuple(map(len, levels))


rows = []
blocks = BASE
for t in range(1001):
    total, lengths, heads, leaves = inspect(blocks)
    expected_lengths = (2+2*t, 2+2*t, 4+2*t, 4+2*t, 18+t)
    profile = tuple(sorted(lengths))
    assert total == 30+9*t and lengths == expected_lengths
    assert {leaves[i] for i in (0, 1, 2, 3)} == {1, 2, 3, 4}
    assert profile[2] >= 3 and profile[4] >= profile[0]+2
    assert sum(x % 2 for x in profile) == t % 2
    cert_hash = sha256(certificate(blocks).encode("ascii")).hexdigest()
    if t == 0:
        assert cert_hash == T0_HASH
    if t == 1:
        assert cert_hash == T1_HASH
    if t == 2:
        assert cert_hash == T2_HASH
    rows.append({
        "M": total,
        "certificate_sha256": cert_hash,
        "heads": heads,
        "leaves": leaves,
        "ordered_lengths": lengths,
        "profile": profile,
        "t": t,
    })
    blocks = refresh(blocks)

stream = "\n".join(
    json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    for row in rows
).encode("utf-8")
print(f"PASS iterations={len(rows)} last_M={rows[-1]['M']}")
print("summary_stream_sha256=" + sha256(stream).hexdigest())
print("t0_certificate_sha256=" + rows[0]["certificate_sha256"])
print("t1_certificate_sha256=" + rows[1]["certificate_sha256"])
print("t2_certificate_sha256=" + rows[2]["certificate_sha256"])

for name, bad, wanted_missing, wanted_extra in (
    ("rotate_heads", refresh(BASE, rotate_heads=1), [26, 28, 30, 34], [27, 29, 31, 31]),
    ("rotate_tails", refresh(BASE, rotate_tails=1), [27, 33], [28, 32]),
):
    total = sum(map(len, bad))
    assert sorted(x for block in bad for x in block) == list(range(1, total + 1))
    assert sorted(block[0] for block in bad) == list(range(total - 4, total + 1))
    missing, extra = multiset_defect(bad)
    assert (missing, extra) == (wanted_missing, wanted_extra)
    print(f"mutation_{name}_missing={missing} extra={extra}")

F, F_counts = alpha_profiles((2, 4, 6, 8, 11), (15, 13, 12, 14, 11), 15, 7)
E, E_counts = alpha_profiles((2, 4, 6, 8, 10), (13, 11, 15, 14, 12), 15, 7)
K = {tuple(sorted((2+2*t, 2+2*t, 4+2*t, 4+2*t, 18+t))) for t in range(1001)}
G = {tuple(sorted((2+2*t, 4+2*t, 6+2*t, 8+2*t, 11+t))) for t in range(1001)}
H = {tuple(sorted((2+2*t, 4+t, 6+2*t, 8+2*t, 10+2*t))) for t in range(1001)}
assert F_counts == E_counts == (1, 5, 25, 125, 625, 3125, 15625, 78125)
assert (len(K & F), len(K & E), len(K & G), len(K & H)) == (0, 0, 0, 0)
print("alpha_level_counts=" + ",".join(map(str, F_counts)))
print("bounded_K_intersections_F_E_G_H=0,0,0,0")
```

Executed verbatim, it returned

```text
PASS iterations=1001 last_M=9030
summary_stream_sha256=6ec43741d59fb239fb2380749e9aaf155012231ba6332b535d47412c2d21d098
t0_certificate_sha256=b0ae9215440ce3258617a207ad891f7ef0933d7871ad5e39fce20e9e3eb8a484
t1_certificate_sha256=fdbe000b2ec125166ec01f9a40962d10109151636004c8c2a9681a704927a490
t2_certificate_sha256=00e7894a9b168e1ab92fc6ec7418fe75a3573845a0a70d5e04115a730b5a2741
mutation_rotate_heads_missing=[26, 28, 30, 34] extra=[27, 29, 31, 31]
mutation_rotate_tails_missing=[27, 33] extra=[28, 32]
alpha_level_counts=1,5,25,125,625,3125,15625,78125
bounded_K_intersections_F_E_G_H=0,0,0,0
```

The head rotation and tail rotation each preserve the complete label set and
the top-five head set but fail the internal-difference multiset.  They show
that neither label bijectivity nor the head set alone validates refresh:
the exact seam pairings do mathematical work.  The 1,001 iterations and
depth-seven intersections are falsification telemetry, not quantified proofs;
the symbolic arguments above establish the universal parameter statements.

## Search status and provenance

The base had appeared only as an unretained `SAT` row in the round-seven
threshold sweep.  It was rerun here with the exact previously hashed transient
alpha-forest solver:

```text
command: /tmp/alpha_topfive_search_noterm 2 2 4 4 18 1000000000 60
status: SAT
entered_states: 44
solver_source_sha256: 7540c33b72e700a6ba6f1e1d94aad3b27d04fb53cb7318c351b3a3b8c1236fd6
solver_binary_sha256: aeb04fd9609dd8aa322808a19732a59cc4274c169e222711dfb8531ce121fd5c
```

Its exact output was

```text
SAT profile=2,2,4,4,18 M=30 cut=15 nodes=44 cert=0|27,3|26,1|29,6,24,2|28,7,23,4|30,15,16,14,17,13,18,12,19,11,20,10,21,9,22,8,25,5
```

The leading `0` is the solver's fixed hub sentinel and is not one of the five
TopFive blocks.  This node performed one search, which returned `SAT`; it
performed no `TIMEOUT`, `UNSAT`, or `NODE_CAP` search.  The status located the
data but is not used as its proof: (6)--(8) and the independent checker verify
the full certificate directly.

Exact replay context was

```text
Python 3.14.4
Linux 7.0.0-15-generic x86_64 GNU/Linux
project imports used by checker: none
network sources used: none
```

## Hostile boundary check and next frontier

The following scope failures were checked explicitly.

1. The construction is not inferred from the old threshold sweep's `SAT`
   label.  A complete base certificate and complete independent verifier are
   retained here.
2. The complement refresh applies to path identities, not to sorted arm
   indices.  Whole blocks are sorted only after each constructed cover.
3. The four extended paths are exactly those ending in `1,2,3,4`; the path
   ending in `5` is unextended.  Mutating head or tail pairings breaks the
   difference interval despite preserving labels and heads.
4. The last-step inverse conditions for `F` and `E` are necessary conditions
   for nonbase states.  Their two bases are handled separately.
5. The `G` separation uses exact total congruence.  The `H` separation uses a
   symmetric multiset invariant after total equality forces the same
   parameter.  Neither is a bounded negative search.
6. Parity excludes only profiles whose exact definitions force different odd
   counts.  It is not promoted to a claim about arbitrary TopFive covers.
7. The frozen Lean theorem proves generic complement refresh, but the new
   base (6) and family (1) remain paper-level until separately formalized.
8. The bounded replay through `t=1000` and alpha words through depth seven is
   telemetry.  It cannot prove exhaustion or nonmembership by itself.

The exact positive conclusion is the infinite family `K` inside the
post-round-eight chosen successor.  The remaining set (3) is still nonempty
and unproved.  This is evidence that the recurrence toolkit continues to
produce strict advances, but it is not evidence that a finite number of
similar rays will exhaust `R`; a genuinely uniform reduction or a broader
construction is still needed for the universal theorem.
