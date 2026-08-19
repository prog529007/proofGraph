# Round-8 untrusted discovery node: refreshing the all-even alpha base

Date: 2026-08-15 UTC

## Authority boundary and exact result

This file is free-form, paper-level mathematical discovery output.  It is not
a Lean theorem, a ProofGraph evidence or validation receipt, an activation, a
closure, or a claim-status update.  This worker created no ProofGraph records
and edited no core, Lean, test, typed-frontier, or campaign-materializer file.

```text
authority=false
claim_status=null
proofgraph_records=0
proofgraph_attempts=0
```

The exact inherited chosen frontier is

```text
R minus (F union E union G),
```

where `R` is the sorted five-arm residual, `F` and `E` are the two branching
alpha-zipper families, and `G` is the complement-refresh family based at the
round-six odd threshold cover.  This node does not infer membership in that
set from the absence of a typed witness.  Instead, it gives a positive
TopFive certificate construction and exact set-theoretic separation proofs.

The new family is

```text
H_t = sort(2+2t, 4+t, 6+2t, 8+2t, 10+2t),   t >= 0.       (1)
```

It is obtained by applying the already proved nine-vertex complement refresh
to the round-seven all-even threshold base.  The exact intersections are

```text
H intersection F = empty,
H intersection E = {H_0},
H intersection G = empty.                                (2)
```

Thus the genuinely new contribution is

```text
H+ = {H_t : t >= 1},                                     (3)
```

an infinite family contained in the exact inherited successor.  On the
chosen sufficient TopFive route, the resulting symbolic successor is

```text
R minus (F union E union G union H).                      (4)
```

This is a strict subtraction because `H_1=(4,5,8,10,12)` and a full replayable
TopFive certificate for it is displayed below.  Nothing here proves (4), all
of `R`, `FiveArmHubZeroPremise`, or the universal six-arm root.

## Frozen context and reconstructed definitions

The following project artifacts were read as mathematical context.  Their byte
identities were recomputed before the argument and search telemetry below.

| Path | Bytes | SHA-256 |
|---|---:|---|
| `runtime/spider_universal_round5/five_arm_core_frontier.md` | 21,094 | `f4c50273b8ef125fcadb39002a312a94cdfdf482d35d5a09d1608e7fae49d50e` |
| `runtime/spider_universal_round6/topfive_recurrence.md` | 15,481 | `a7a281f2f7ff94538049cdf2bfecc241e9545e334515c907a0be49eb3bc740c7` |
| `runtime/spider_universal_round7/topfive_successor_search.md` | 14,990 | `56240e2d3e9e347332ea637459d35880af6268f5ca20c0f12bd5d643429238c2` |
| `runtime/spider_universal_round7/topfive_structural_attack.md` | 18,206 | `803b6e0f071b4ac1127f8be0a47924f147f561d615b7bceaa7cbbd40bd0f06f3` |
| `runtime/spider_universal_round7/topfive_frontier.scope.json` | 5,759 | `ef8b694cb3220332d361c11f87ffff2a3a6bd6767d532e25ddf832f6f00f2a58` |
| `src/proofgraph_spider_universal_round7/frontier.py` | 57,736 | `87dee9c49b38c4eadaa43cec42b94228817881b1292fceb5f31aaeee259efc80` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFivePathCover.lean` | 16,044 | `6351f068b77dd4daa7b808862c50103268fa4ee717e9f4e024bd582d53bac224` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFivePathCoverAudit.lean` | 2,075 | `cb9200178f2d34b882b436fa2a0d9a273f54012294fd694856b4eb6c11f37e20` |

For a sorted profile, write

```text
2 <= a0 <= a1 <= a2 <= a3 <= a4,
M = a0+a1+a2+a3+a4.
```

The broad and exact residuals are

```text
R0 := a2 >= 3 and a4 >= a0+2,
R  := R0 minus A minus B minus C minus D minus E_W,       (5)
```

where, for odd `d`, the Walecki shapes and exact lower bounds are

```text
A   ((d+1)/2,d,d,d,d),                   d>=5,
B   ((d+1)/2,d,d,2d,3d),                 d>=3,
C   (d,d,(3d+1)/2,2d,3d),                d>=3,
D   ((d+1)/2,d,d,2d,4d),                 d>=3,
E_W (d,(3d+1)/2,2d,3d,3d),               d>=3.           (6)
```

The subscript in `E_W` distinguishes the Walecki shape from the alpha family
`E`.  `TopFivePathCover(a)` means five ordered blocks with lengths `a_i`,
labels exactly `1,...,M`, heads exactly `M-4,...,M`, and within-block
differences exactly `1,...,M-5`.  The frozen Lean bridge proves that concrete
data with these fields yields a hub-zero graceful labeling.  It does not prove
the existence statement constructed on paper here.

The two alpha families use ordered path identities and the raw update

```text
a_i' = a_i+2h_i,
h_i' = h_i,
h_j' = h_j+h_i for j != i,
c'   = c+h_i,                                            (7)
```

with whole blocks sorted only when interpreting a profile.  Their exact bases
and invariant vectors `delta_i=a_i+2h_i-2c` are

```text
F: a=(2,4,6,8,11), h=(15,13,12,14,11), c=15,
   delta=(2,0,0,6,3);

E: a=(2,4,6,8,10), h=(13,11,15,14,12), c=15,
   delta=(-2,-4,6,6,4).                                  (8)
```

The exact refresh family already removed in round seven is

```text
G_s = sort(2+2s,4+2s,6+2s,8+2s,11+s),   s>=0,            (9)
```

with total `31+9s`.  These are positive definitions.  No failed search or
missing witness is used as a negative membership test anywhere below.

## The complement-refresh theorem

The construction is restated so the application does not depend on solver
status.  Let `B_0,...,B_4` be a TopFive cover at total `M`, with heads `r_i`
and leaves `z_i`.  Suppose four path identities `I` satisfy

```text
{z_i : i in I} = {1,2,3,4}.                             (10)
```

Put `phi(x)=M+5-x`.  On a distinguished path, replace

```text
[r_i, ..., z_i]
```

by

```text
[r_i+9, phi(r_i), ..., phi(z_i), z_i],                  (11)
```

and on the remaining path omit the final `z_i`.  This adds two vertices to
the four distinguished paths and one to the fifth.

The labels split into the three disjoint sets

```text
{1,2,3,4}, {5,...,M+4}, {M+5,...,M+9},                  (12)
```

so they are exactly `1,...,M+9`; the prepended labels are exactly the new top
five heads.  Reflection preserves all old differences `1,...,M-5`.  If an old
head is `r=M-4+j`, with `j=0,...,4`, its new head seam is

```text
(r+9)-phi(r) = M-4+2j,
```

giving `{M-4,M-2,M,M+2,M+4}`.  The four tail seams are

```text
phi(z)-z = M+5-2z,   z=1,2,3,4,
```

giving `{M-3,M-1,M+1,M+3}`.  Together the nine seams are exactly
`M-4,...,M+4`, the required new part of the difference set.  Hence (11) is a
TopFive cover at total `M+9`.

Each distinguished path again ends in the literal old value `z_i`.  The same
four leaves therefore remain exactly `{1,2,3,4}`, making the construction
repeatable without another existence hypothesis.  This proof also explains
why the head-to-root and leaf-to-low-label pairings in (11) cannot be chosen
arbitrarily; explicit failed pairings are recorded below.

## Applying refresh to the all-even threshold base

The round-seven `E` base is the exact cover

```text
[28,3]
[30,6,25,5]
[29,7,21,8,24,1]
[26,9,20,10,19,11,23,2]
[27,12,18,13,17,14,16,15,22,4].                        (13)
```

Its ordered leaves are `(3,5,1,2,4)`.  Thus path identities
`I={0,2,3,4}` satisfy (10), while path 1 is the unique unextended path.  One
refresh changes the ordered length vector by `(2,1,2,2,2)`, preserves those
four designated leaves, and can be repeated.  After `t` steps the raw ordered
length vector is

```text
(2+2t, 4+t, 6+2t, 8+2t, 10+2t),                        (14)
```

which proves the TopFive assertion for the sorted profile (1).  Sorting here
means permuting whole blocks after the construction; no fixed coordinate
order is assumed as `t` grows and labels within a block are never sorted.

The totals are `N_t=30+9t`, so all parameters give distinct profiles and `H`
is infinite.

## Exact containment in `R`

The maximum raw coordinate in (14) is

```text
L_t=10+2t.                                               (15)
```

The coordinate `2+2t` is eight smaller, so the longest and shortest sorted
coordinates differ by at least eight.  At most one raw coordinate is below
four, while the other four are at least four, so the third sorted coordinate
is at least four.  Thus every `H_t` satisfies both conditions in `R0`.

When `t` is even all five coordinates are even.  When `t` is odd, `4+t` is
the unique odd coordinate.  The Walecki shapes (6) have respectively 4 or 5,
3 or 4, 3 or 4, 2 or 3, and 3 or 4 odd coordinates.  Consequently no `H_t`
belongs to a Walecki family, and

```text
H subset R.                                             (16)
```

Parity is used only for the already formalized Walecki exclusions.  It is not
used to assert nonmembership in `F`, `E`, or `G`.

## Exact separation from `F` and `E`

The separation uses the raw generator equation (7), not bounded generation.
Consider either alpha family at a predecessor with total `P`, selected arm
length `b_i`, seam `h_i`, forced alpha cut `c`, and invariant `delta_i`.  If
the family has `o` odd arms, then `2c=P-o`.  The newly updated coordinate is

```text
A_i = b_i+2h_i
    = 2c+delta_i
    = P-o+delta_i
    = P+k_i,             k_i:=delta_i-o.                 (17)
```

If the new total is `N`, then `N=P-b_i+A_i`, and solving the two raw equations
for the predecessor coordinate gives

```text
b_i = 2A_i-k_i-N.                                       (18)
```

Every predecessor arm is at least two.  Therefore every nonbase sorted
profile in the family must admit some assignment of one sorted coordinate to
the last-updated path identity such that

```text
2A_i-k_i-N >= 2.                                        (19)
```

For `F`, `o=1` and (8) gives

```text
k=(1,-1,-1,5,2),   min(k)=-1.
```

For `E`, `o=0` and

```text
k=(-2,-4,6,6,4),   min(k)=-4.                           (20)
```

Since every candidate coordinate is at most its sorted maximum `L`, necessary
conditions for a nonbase member are respectively

```text
F: 2L+1-N >= 2,
E: 2L+4-N >= 2.                                         (21)
```

For (14)--(15), the left sides are

```text
2L_t+1-N_t = -9-5t,
2L_t+4-N_t = -6-5t,                                     (22)
```

both strictly below two.  Hence no `H_t` is a nonbase member of either alpha
family, independently of how the sorted arms might be assigned back to path
identities.

The base cases must be handled separately because (18) applies only after a
last generator.  The `F` base has total 31, unequal to every `30+9t`.  The `E`
base is literally

```text
H_0=E_0=(2,4,6,8,10).
```

For `t>=1`, `H_t` has total greater than 30 and therefore cannot be the `E`
base.  This proves the first two exact statements in (2), including the
single intentional overlap rather than incorrectly claiming disjointness.

## Exact separation from `G`

By (9), every `G_s` has total `31+9s`; every `H_t` has total `30+9t`.  Equality
would require `9(t-s)=1`, which has no integral solution.  Therefore

```text
H intersection G = empty.                              (23)
```

Equations (16), (2), and the explicit treatment of `H_0` prove that every
`H_t` with `t>=1` lies in the inherited exact successor.  This conclusion is
a mathematical nonmembership proof against the set definitions.  It is not
an inference from failure to supply one of the round-seven positive witness
objects.

## Mechanically replayable strictness certificate

At `t=1`, (11) applied directly to (13) gives total `39`, raw and sorted length
profile `(4,5,8,10,12)`, and the five blocks

```text
[37,7,32,3]
[39,5,29,10,30]
[38,6,28,14,27,11,34,1]
[35,9,26,15,25,16,24,12,33,2]
[36,8,23,17,22,18,21,19,20,13,31,4].                   (24)
```

Their difference rows are

```text
[30,25,29]
[34,24,19,20]
[32,22,14,13,16,23,33]
[26,17,11,10,9,8,12,21,31]
[28,15,6,5,4,3,2,1,7,18,27].                           (25)
```

The flattened labels are exactly `1,...,39`, the heads are exactly
`35,...,39`, and (25) is exactly `1,...,34`.  The leaves on paths
`0,2,3,4` remain `(3,1,2,4)`.  Joining entries with commas and blocks with
`|`, with no spaces or terminal newline, gives

```text
37,7,32,3|39,5,29,10,30|38,6,28,14,27,11,34,1|35,9,26,15,25,16,24,12,33,2|36,8,23,17,22,18,21,19,20,13,31,4
certificate_sha256=b760a0e98c083fee465f528a71cdd9fdb012a4ac689314aedb4e70fcffbf6d58
```

This exact certificate proves strictness of the new subtraction at the paper
level; no SAT status is being substituted for its displayed data.

For an additional recurrence boundary check, the `t=2` canonical certificate
has hash

```text
75302937a8472c444e2e3763af49bdc70815a260c175c27d1466fe4dd8290cf1
```

and raw/sorted profile `(6,6,10,12,14)` at total 48.

## Independent computation and falsification telemetry

A standalone Python checker independently implemented (11), without importing
project code.  Its complete source is retained below.  For every
`t=0,...,1000`, it reconstructs the full blocks and checks:

1. raw lengths exactly (14) and total exactly `30+9t`;
2. flattened labels exactly `1,...,30+9t`;
3. heads exactly the top five labels;
4. internal differences exactly `1,...,30+9t-5`;
5. distinguished leaves exactly `{1,2,3,4}`;
6. the two `R0` inequalities after sorting; and
7. the full-certificate SHA-256 included in a canonical JSON summary stream.

The summary stream has one exact JSON object for every `t` in increasing
order.  Before serialization, every row has exactly these seven literal keys
and value types:

```text
"M"                      nonnegative decimal integer
"certificate_sha256"     64-character lowercase hexadecimal string
"heads"                  five-element integer array in path order
"leaves"                 five-element integer array in path order
"ordered_lengths"        five-element integer array in path order
"profile"                five-element nondecreasing integer array
"t"                      nonnegative decimal integer
```

Each row is serialized by Python `json.dumps` with
`sort_keys=True`, `separators=(",", ":")`, and `ensure_ascii=True`.  Python
tuples therefore become JSON arrays, keys appear in lexicographic order, and
there is no intra-row whitespace.  The 1,001 row strings are joined by the
single byte `0a` between adjacent rows, with no leading or terminal newline,
then encoded as UTF-8.  SHA-256 is taken over those exact bytes.

The complete replay source is:

```python
from collections import Counter
from hashlib import sha256
import json

BASE = (
    (28, 3),
    (30, 6, 25, 5),
    (29, 7, 21, 8, 24, 1),
    (26, 9, 20, 10, 19, 11, 23, 2),
    (27, 12, 18, 13, 17, 14, 16, 15, 22, 4),
)
T1_HASH = "b760a0e98c083fee465f528a71cdd9fdb012a4ac689314aedb4e70fcffbf6d58"
T2_HASH = "75302937a8472c444e2e3763af49bdc70815a260c175c27d1466fe4dd8290cf1"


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
                new_arms[chosen] += 2 * h
                for other in range(5):
                    if other != chosen:
                        new_seams[other] += h
                state = (tuple(new_arms), tuple(new_seams), cut + h)
                next_level.add(state)
                profiles.add(tuple(sorted(new_arms)))
        levels.append(next_level)
    return profiles, tuple(map(len, levels))


rows = []
blocks = BASE
for t in range(1001):
    total, lengths, heads, leaves = inspect(blocks)
    expected_lengths = (2 + 2 * t, 4 + t, 6 + 2 * t, 8 + 2 * t, 10 + 2 * t)
    profile = tuple(sorted(lengths))
    assert total == 30 + 9 * t and lengths == expected_lengths
    assert {leaves[i] for i in (0, 2, 3, 4)} == {1, 2, 3, 4}
    assert profile[2] >= 3 and profile[4] >= profile[0] + 2
    cert_hash = sha256(certificate(blocks).encode("ascii")).hexdigest()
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
print("t1_certificate_sha256=" + rows[1]["certificate_sha256"])
print("t2_certificate_sha256=" + rows[2]["certificate_sha256"])

for name, bad, wanted_missing, wanted_extra in (
    ("rotate_heads", refresh(BASE, rotate_heads=1), [26, 28, 30, 34], [27, 29, 29, 33]),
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
H = {tuple(sorted((2 + 2*t, 4 + t, 6 + 2*t, 8 + 2*t, 10 + 2*t))) for t in range(1, 1001)}
G = {tuple(sorted((2 + 2*t, 4 + 2*t, 6 + 2*t, 8 + 2*t, 11 + t))) for t in range(1001)}
assert F_counts == E_counts == (1, 5, 25, 125, 625, 3125, 15625, 78125)
assert (len(H & F), len(H & E), len(H & G)) == (0, 0, 0)
print("alpha_level_counts=" + ",".join(map(str, F_counts)))
print("bounded_H_intersections_F_E_G=0,0,0")
```

Executed verbatim, it returned

```text
PASS iterations=1001 last_M=9030
summary_stream_sha256=e689a79735f5cf86d58ce943c35626a2d7979908f859a317beab2ff73a47e85a
t1_certificate_sha256=b760a0e98c083fee465f528a71cdd9fdb012a4ac689314aedb4e70fcffbf6d58
t2_certificate_sha256=75302937a8472c444e2e3763af49bdc70815a260c175c27d1466fe4dd8290cf1
mutation_rotate_heads_missing=[26, 28, 30, 34] extra=[27, 29, 29, 33]
mutation_rotate_tails_missing=[27, 33] extra=[28, 32]
alpha_level_counts=1,5,25,125,625,3125,15625,78125
bounded_H_intersections_F_E_G=0,0,0
```

This output was regenerated after retaining the exact schema and source.  The
digest is reproducibility telemetry, not a quantified proof.

Two label-preserving mutations were required to fail at the first refresh.

* Cyclically rotating the five fresh heads among the transformed paths retains
  labels `1,...,39` and heads `35,...,39`, but its difference multiset misses
  `26,28,30,34` and has extra copies `27,29,29,33`.
* Cyclically rotating the four appended low labels among the distinguished
  leaves also retains the full label and head sets, but misses differences
  `27,33` and has extra copies `28,32`.

Thus label bijectivity and the top-five head set do not suffice; both seam
pairings used in the proof do mathematical work.

As a separate bounded falsification check, the raw alpha equations generated
all `5^d` states of both `F` and `E` at each exact depth `d=0,...,7`, with
level counts

```text
1,5,25,125,625,3125,15625,78125.
```

The sorted profiles of `H_1,...,H_1000` had zero intersections with those two
bounded profile sets and with `G_0,...,G_1000`.  This bounded comparison is
consistent with (17)--(23), but it is not used in place of those symbolic
proofs.

Exact execution context was

```text
Python 3.14.4
Linux 7.0.0-15-generic x86_64 GNU/Linux
project imports used by checker: none
network sources used: none
```

The checker source is retained in this report and can be piped verbatim to the
listed interpreter.  The permanent proof-carrying object remains the displayed
certificate plus the symbolic recurrence, not the process result.

## Hostile scope check and next exact frontier

The following failure modes were checked explicitly.

1. `H_0` is not new: it is exactly the `E` base.  The new family contribution
   starts at `t=1`; writing `union H` in (4) is harmless only because that
   one redundant member is already removed by `E`.
2. The last-step inverse uses the exact raw path generator (7), the forced
   alpha-cut equation, and predecessor arm lower bound two.  It does not
   assume that sorted coordinates retain their old path identities.
3. The separation inequalities are necessary conditions for nonbase `F` or
   `E` states.  The two bases are checked separately rather than accidentally
   subjected to a nonexistent last step.
4. The `G` separation uses the exact total congruence, not parity or bounded
   enumeration.
5. The complement refresh keeps path identities through every recurrence.
   Whole blocks may be sorted only after constructing the cover.
6. The refresh theorem does not need alpha structure.  The inherited `E`
   certificate happens to be alpha, but no alpha-only obstruction is promoted
   to a claim about arbitrary TopFive or hub-zero labelings.
7. The 1,001 recurrence checks and depth-seven family comparison are
   falsification telemetry.  Quantified claims rest on the symbolic proofs.
8. This result remains paper-level.  The general complement refresh and this
   `E`-base application have not been promoted to a new Lean theorem here.

The exact positive conclusion of this node is the infinite TopFive family
`H+` inside `R minus (F union E union G)`.  The exact chosen successor after
using it is (4), which remains nonempty and unproved.  No counterexample to
TopFive on that successor was found, and no universal graceful-spider theorem
is claimed.
