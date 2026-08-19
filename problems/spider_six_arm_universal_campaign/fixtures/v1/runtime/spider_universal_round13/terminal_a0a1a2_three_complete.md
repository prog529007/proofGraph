# Round-13 authority-inert closure of the complete `(3,3,3,d,n)` face

Date: 2026-08-15 UTC

## Authority boundary and exact outcome

This is free-form mathematical discovery output. It is not a Lean theorem, a
ProofGraph evidence or validation receipt, an activation, a closure of a
ProofGraph claim, a typed-frontier update, or a campaign-status update. This
worker created no ProofGraph record and edited no core, Lean, test,
typed-frontier, campaign, or shared documentation file.

```text
authority=false
claim_status=null
proofgraph_records=0
proofgraph_attempts=0
```

The exact paper-level theorem established here is

```text
For every pair of integers 3 <= d <= n,
the five-arm spider S(3,3,3,d,n) has a graceful labeling
whose hub is labeled 0.                                      (1)
```

This closes exactly the two-parameter `c=3` subface left partially open in
round 12, namely the profiles `(3,3,3,d,n)`.
It does not close every profile with first two arms `(3,3)`, the other
terminal side with first arm two, the full five-arm premise, or the universal
six-arm theorem.

The proof is a disjoint exact case partition:

```text
d=3:     explicit certificates for 3 <= n <= 16; fixed crack for n >= 17
d=4:     explicit certificates for 4 <= n <= 16; fixed crack for n >= 17
d=5:     explicit certificates for 5 <= n <= 14; fixed crack for n >= 15
d=6:     explicit certificates for 6 <= n <= 14; fixed crack for n >= 15
7<=d<=15:
         the 25 explicit certificates below until
         n = ceil(d/2)+7; round-12 theorem thereafter
d>=16:  round-12 theorem for every n>=d
```

Thus the new finite part has `46+25=71` members, and the four new
quantified cracks plus the already reviewed round-12 theorem cover every
remaining member.

## Frozen context and exact normal forms

The following context identities were recomputed during the final audit.

| Path | Bytes | SHA-256 |
|---|---:|---|
| `runtime/spider_universal_round10/topfive_refresh_exhaustion.md` | 18,069 | `072fe4d8113dee5edd7b83981473005060f45a63fa773ceaee0a1e50eb1fe48c` |
| `runtime/spider_universal_round11/topfive_terminal_boundary_long_tail.md` | 12,268 | `5588a075450ab3a794d9acb3a67365491af18eeced33be72a804f4aa6854e6ba` |
| `runtime/spider_universal_round12/terminal_a0a1_three_face.md` | 17,022 | `6a7f359c7ca467b68b3449b2baf542a88328599da25759655c8a4d11c8b1c5fb` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFivePathCover.lean` | 16,044 | `6351f068b77dd4daa7b808862c50103268fa4ee717e9f4e024bd582d53bac224` |

For a five-arm profile of total size `M`, a block certificate omits the hub
`0`; each block lists one arm from root to leaf. It is hub-zero graceful
exactly when the blocks have the target lengths, use each label
`1,...,M` once, and the five hub differences (the block heads) together
with all consecutive within-block differences use `1,...,M` once.

The stronger exact `TopFivePathCover` predicate additionally requires the
five heads to be `M-4,...,M`; equivalently its internal differences are
`1,...,M-5`. All 71 finite certificates below satisfy this stronger
predicate. The four infinite cracks need and claim only the weaker hub-zero
normal form.

## Seventy-one complete finite certificates

The following is the complete finite key set, not a sample. Each row is
`profile:block0|...|block4`; the hub `0` is omitted. The first 46 rows
are precisely the four bottom finite ranges, and the final 25 rows are
precisely the low-tail remainder listed by round 12.

```text
3,3,3,3,3:15,9,7|14,10,2|13,6,5|12,3,8|11,1,4
3,3,3,3,4:16,10,2|15,8,7|14,9,5|12,1,11|13,4,6,3
3,3,3,3,5:17,11,6|16,9,10|15,7,3|14,5,8|13,1,12,2,4
3,3,3,3,6:18,12,3|17,10,11|16,8,6|15,5,9|14,1,13,2,7,4
3,3,3,3,7:19,12,8|18,10,9|17,11,6|16,7,4|15,1,14,2,13,3,5
3,3,3,3,8:20,12,11|19,13,6|18,9,5|17,7,4|16,1,15,2,14,3,8,10
3,3,3,3,9:21,14,4|20,12,13|19,10,6|18,7,9|17,1,16,2,15,3,8,5,11
3,3,3,3,10:22,14,11|21,12,7|20,10,8|19,13,6|18,1,17,2,16,3,15,4,5,9
3,3,3,3,11:23,15,5|22,13,7|21,14,12|20,9,10|19,1,18,2,17,3,16,4,8,11,6
3,3,3,3,12:24,15,12|23,13,6|22,14,8|21,10,9|20,1,19,2,18,3,17,4,16,11,7,5
3,3,3,3,13:25,16,13|24,14,7|23,15,10|22,11,9|21,1,20,2,19,3,18,4,17,5,6,12,8
3,3,3,3,14:26,17,6|25,15,10|24,16,13|23,11,12|22,1,21,2,20,3,19,4,18,5,9,7,14,8
3,3,3,3,15:27,17,11|26,15,7|25,16,14|24,12,8|23,1,22,2,21,3,20,4,19,5,18,13,6,9,10
3,3,3,3,16:28,18,14|27,16,10|26,17,12|25,13,11|24,1,23,2,22,3,21,4,20,5,19,6,9,8,15,7
3,3,3,4,4:17,11,3|16,9,8|15,10,6|14,5,7,4|13,1,12,2
3,3,3,4,5:18,11,7|16,10,8|15,6,3|17,9,4,5|14,1,13,2,12
3,3,3,4,6:19,12,8|17,11,9|16,7,4|18,10,5,6|15,1,14,2,13,3
3,3,3,4,7:20,13,4|18,12,9|17,7,5|19,11,10,6|16,1,15,2,14,3,8
3,3,3,4,8:21,14,4|20,12,9|19,10,6|18,7,8,13|17,1,16,2,15,3,5,11
3,3,3,4,9:21,12,6|20,13,11|19,9,8|22,14,10,5|18,1,17,2,16,3,15,4,7
3,3,3,4,10:23,15,5|21,14,10|20,9,12|22,13,7,8|19,1,18,2,17,3,16,4,6,11
3,3,3,4,11:24,15,9|22,14,11|21,10,8|23,13,6,5|20,1,19,2,18,3,17,4,16,12,7
3,3,3,4,12:25,16,12|24,14,8|22,11,9|23,15,10,7|21,1,20,2,19,3,18,4,17,5,6,13
3,3,3,4,13:26,17,6|25,15,10|23,11,12|24,16,13,9|22,1,21,2,20,3,19,4,18,5,7,14,8
3,3,3,4,14:26,15,8|25,16,10|24,12,11|27,17,14,6|23,1,22,2,21,3,20,4,19,5,18,13,9,7
3,3,3,4,15:28,18,14|27,16,10|25,13,11|26,17,12,9|24,1,23,2,22,3,21,4,20,5,19,6,7,15,8
3,3,3,4,16:28,17,12|27,18,15|26,13,9|29,19,7,14|25,1,24,2,23,3,22,4,21,5,20,6,8,16,10,11
3,3,3,5,5:19,12,3|18,10,7|16,6,5|17,11,9,4,8|15,1,14,2,13
3,3,3,5,6:20,13,4|19,11,8|17,7,6|18,12,10,5,9|16,1,15,2,14,3
3,3,3,5,7:21,13,9|19,12,7|18,8,5|20,11,10,4,6|17,1,16,2,15,3,14
3,3,3,5,8:22,14,10|20,13,8|19,9,6|21,12,11,5,7|18,1,17,2,16,3,15,4
3,3,3,5,9:23,15,5|21,14,10|20,9,8|22,13,11,6,12|19,1,18,2,17,3,16,4,7
3,3,3,5,10:24,15,12|23,13,6|22,14,8|21,10,9,5,7|20,1,19,2,18,3,17,4,16,11
3,3,3,5,11:25,16,13|24,14,8|22,11,9|23,15,10,6,7|21,1,20,2,19,3,18,4,17,5,12
3,3,3,5,12:26,17,6|24,16,12|23,11,8|25,15,13,7,14|22,1,21,2,20,3,19,4,18,5,10,9
3,3,3,5,13:27,17,11|26,15,8|25,16,13|24,12,7,9,10|23,1,22,2,21,3,20,4,19,5,18,14,6
3,3,3,5,14:27,16,10|26,17,12|25,13,11|28,18,14,7,15|24,1,23,2,22,3,21,4,20,5,19,6,9,8
3,3,3,6,6:21,14,4|20,12,9|19,10,6|18,7,8,13,11,5|17,1,16,2,15,3
3,3,3,6,7:22,14,4|21,12,9|19,8,7|20,13,11,5,10,6|18,1,17,2,16,3,15
3,3,3,6,8:23,15,5|22,13,10|20,9,8|21,14,12,6,11,7|19,1,18,2,17,3,16,4
3,3,3,6,9:24,15,11|23,13,7|21,10,8|22,14,9,6,5,12|20,1,19,2,18,3,17,4,16
3,3,3,6,10:25,16,12|24,14,8|22,11,9|23,15,10,7,6,13|21,1,20,2,19,3,18,4,17,5
3,3,3,6,11:26,17,6|25,15,12|23,11,10|24,16,14,7,13,8|22,1,21,2,20,3,19,4,18,5,9
3,3,3,6,12:26,15,7|25,16,9|24,12,11|27,17,14,8,6,10|23,1,22,2,21,3,20,4,19,5,18,13
3,3,3,6,13:27,16,9|26,17,12|25,13,11|28,18,15,7,8,14|24,1,23,2,22,3,21,4,20,5,19,6,10
3,3,3,6,14:28,17,12|27,18,15|26,13,11|29,19,7,14,8,16|25,1,24,2,23,3,22,4,21,5,20,6,10,9
3,3,3,7,7:23,15,4|21,11,7|20,8,10|22,13,14,9,6,12,5|19,1,18,2,17,3,16
3,3,3,7,8:24,16,5|22,12,8|21,9,11|23,14,15,10,7,13,6|20,1,19,2,18,3,17,4
3,3,3,7,9:25,16,5|24,14,8|22,10,11|23,15,12,7,9,13,6|21,1,20,2,19,3,18,4,17
3,3,3,7,10:25,15,10|24,16,13|23,11,9|26,17,6,12,8,7,14|22,1,21,2,20,3,19,4,18,5
3,3,3,7,11:27,17,13|26,15,9|24,12,10|25,16,11,8,7,14,6|23,1,22,2,21,3,20,4,19,5,18
3,3,3,8,8:24,15,11|23,13,10|22,9,8|25,17,5,16,14,7,12,6|21,1,20,2,19,3,18,4
3,3,3,8,9:25,15,8|24,13,16|23,10,9|26,17,5,11,7,12,14,6|22,1,21,2,20,3,19,4,18
3,3,3,8,10:27,18,6|25,14,9|24,11,8|26,16,15,7,13,17,10,12|23,1,22,2,21,3,20,4,19,5
3,3,3,8,11:27,16,11|26,17,14|25,12,10|28,18,6,13,9,15,7,8|24,1,23,2,22,3,21,4,20,5,19
3,3,3,9,9:26,16,13|25,14,6|24,10,11|27,18,5,17,12,8,15,9,7|23,1,22,2,21,3,20,4,19
3,3,3,9,10:27,17,14|26,15,7|25,11,12|28,19,6,18,13,9,16,10,8|24,1,23,2,22,3,21,4,20,5
3,3,3,9,11:29,19,6|27,15,11|26,12,9|28,17,16,7,14,8,10,18,13|25,1,24,2,23,3,22,4,21,5,20
3,3,3,9,12:30,20,7|28,16,12|27,13,10|29,18,17,8,15,9,11,19,14|26,1,25,2,24,3,23,4,22,5,21,6
3,3,3,10,10:28,18,13|27,16,12|26,11,10|29,20,6,19,7,9,17,14,8,15|25,1,24,2,23,3,22,4,21,5
3,3,3,10,11:29,18,13|28,16,9|27,12,11|30,20,6,19,17,8,14,10,7,15|26,1,25,2,24,3,23,4,22,5,21
3,3,3,10,12:30,19,16|29,17,11|28,13,14|31,21,7,20,15,8,12,10,18,9|27,1,26,2,25,3,24,4,23,5,22,6
3,3,3,11,11:30,19,14|29,17,13|28,12,11|31,21,6,20,7,9,18,15,8,16,10|27,1,26,2,25,3,24,4,23,5,22
3,3,3,11,12:31,20,15|30,18,14|29,13,12|32,22,7,21,8,10,19,16,9,17,11|28,1,27,2,26,3,25,4,24,5,23,6
3,3,3,11,13:32,20,15|31,18,11|30,14,13|33,22,7,21,17,8,16,10,12,9,19|29,1,28,2,27,3,26,4,25,5,24,6,23
3,3,3,12,12:32,21,9|31,18,14|30,13,16|33,23,7,22,8,15,10,19,17,11,12,20|29,1,28,2,27,3,26,4,25,5,24,6
3,3,3,12,13:33,21,17|32,19,13|31,14,15|34,23,7,22,8,16,11,18,9,12,10,20|30,1,29,2,28,3,27,4,26,5,25,6,24
3,3,3,13,13:34,22,9|33,19,15|32,14,13|35,24,7,23,8,16,21,12,10,20,17,11,18|31,1,30,2,29,3,28,4,27,5,26,6,25
3,3,3,13,14:35,23,10|34,20,14|33,15,18|36,25,8,24,9,17,19,12,16,11,21,22,13|32,1,31,2,30,3,29,4,28,5,27,6,26,7
3,3,3,14,14:36,23,18|35,21,14|34,15,12|37,26,8,25,9,24,22,10,20,11,19,13,17,16|33,1,32,2,31,3,30,4,29,5,28,6,27,7
3,3,3,15,15:38,24,18|37,22,17|36,16,13|39,27,8,26,9,25,23,10,21,11,20,12,19,15,14|35,1,34,2,33,3,32,4,31,5,30,6,29,7,28
```

The canonical stream is obtained by joining those exact 71 displayed rows
with newline characters, with no terminal newline:

```text
finite_certificate_count=71
finite_low_ray_count=46
finite_round12_gap_count=25
finite_stream_sha256=
efc5ea41d3e401057f9c666525ac24fdf3e8361f5399336a19ae475b0af97bef
```

The 25 former gaps have the exact ranges

```text
d=7:  n=7,...,11       d=8:  n=8,...,11
d=9:  n=9,...,12       d=10: n=10,...,12
d=11: n=11,...,13      d=12: n=12,13
d=13: n=13,14          d=14: n=14
d=15: n=15.
```

For `7<=d<=15`, the next value is
`n=ceil(d/2)+8`, exactly the first value covered by the round-12
quantified theorem. For `d>=16`, that theorem covers every sorted
`n>=d`.

## One finite-crack scheme for all four omitted rays

The finite-crack bridge is proved in full generality in the frozen round-11
report. The specialization is repeated here so the quantifiers and endpoints
are auditable without inference from search.

Fix the four completed arm lengths

```text
(b0,b1,b2,b3) = (3,3,3,d),       S = 9+d,
```

let the crack prefix on the long arm have length `t`, and put

```text
q = n-t,
Q = S+t,
A = 1+floor(t/2)+3*floor(3/2)+floor(d/2).               (2)
```

For each of the four pairs

```text
(d,t) = (3,10), (4,9), (5,8), (6,7),
```

equation (2) gives the same constants

```text
A=10, Q=22.                                              (3)
```

Reserve `10,...,q+9` for a graceful tail of order `q`. Write
`H_j=q+j` and `L_j=j`. In each display below, the last token of the
fifth block denotes the first tail label and occurs only once: the preceding
tokens are the crack prefix, and the complete tail begins at that final
token.

In every row the first four block lengths are exactly `(3,3,3,d)`. The
fifth arm has `t` prefix vertices followed by the `q` tail vertices, so its
length is exactly `t+q=n`.

```text
d=3, t=10, tail starts H3=q+3:
H15,L4,H17 | H16,L6,H18 | H19,L2,H20 |
H22,L1,H21 |
H14,L7,H13,L5,H10,L9,H11,L8,H12,L3,H3

d=4, t=9, tail starts L17=17:
H15,L4,H18 | H19,L2,H20 | H22,L1,H21 |
H13,L8,H12,L3 |
H16,L6,H14,L7,H10,L9,H11,L5,H17,L17

d=5, t=8, tail starts H3=q+3:
H15,L4,H17 | H19,L2,H20 | H22,L1,H21 |
H16,L7,H11,L6,H18 |
H14,L8,H10,L9,H12,L5,H13,L3,H3

d=6, t=7, tail starts L17=17:
H15,L4,H18 | H19,L2,H20 | H22,L1,H21 |
H16,L6,H14,L7,H12,L3 |
H13,L9,H10,L8,H11,L5,H17,L17
```

Removing spaces and prefixing each row by `d:t:`, then joining the four
rows in increasing `d` with newlines and no terminal newline, gives

```text
crack_count=4
crack_stream_sha256=
c5e3c026d423c4e255bb71db11f98de48a94da559698ac9cf1f6d6a564f61a59
```

### Exact offset check

Each hub edge and each crack-prefix edge is a difference of the form
`q+j`. After subtracting `q`, the five rows of offsets are:

```text
d=3:
15,11,13 | 16,10,12 | 19,17,18 | 22,21,20 |
14,7,6,8,5,1,2,3,4,9,0

d=4:
15,11,14 | 19,17,18 | 22,21,20 | 13,5,4,9 |
16,10,8,7,3,1,2,6,12,0

d=5:
15,11,13 | 19,17,18 | 22,21,20 | 16,9,4,5,12 |
14,6,2,1,3,7,8,10,0

d=6:
15,11,14 | 19,17,18 | 22,21,20 | 16,10,8,7,5,9 |
13,4,1,2,3,6,12,0
```

Every displayed row-set is exactly `0,...,22`. The non-tail tokens use
the high offsets `10,...,22` and low offsets `1,...,9` exactly once.
Consequently their actual labels are exactly

```text
1,...,9 and q+10,...,q+22,                              (4)
```

while the tail uses exactly `10,...,q+9`. These disjoint intervals are
all labels `1,...,q+22`.

The crack differences are exactly `q,...,q+22`. The graceful tail has
differences exactly `1,...,q-1`. Hence all differences are exactly

```text
1,...,q+22.                                              (5)
```

Finally, `d+t=13`, so the total number of spider edges is

```text
M=9+d+n=9+d+t+q=q+22.                                   (6)
```

Equations (4)--(6) prove the full label and difference partitions for every
allowed `q`; this is the quantified proof, rather than an extrapolation
from solver outputs.

### Exact endpoint ranges

For even `t` (the `d=3,5` cracks), the tail endpoint is `q+3`.
It belongs to `10,...,q+9` exactly when `q>=7`. At `q=7`, use the
explicit minimum-first Walecki tail

```text
10,16,11,15,12,14,13.
```

For every `q>=8`, its normalized label on `1,...,q` is `q-6`, which
is non-extreme, so the published one-prescribed-endpoint graceful-permutation
theorem supplies the tail.

For odd `t` (the `d=4,6` cracks), the endpoint is `17`. It belongs
to the tail interval exactly when `q>=8`. At `q=8`, use the explicit
maximum-first Walecki tail

```text
17,10,16,11,15,12,14,13.
```

For every `q>=9`, its normalized label is `8` on `1,...,q`, hence is
non-extreme, and the same theorem supplies the tail.

The sole external dependency is Pavol Gvozdjak, *On the Oberwolfach Problem
for Cycles with Multiple Lengths*, Simon Fraser University PhD thesis
(2004), Lemma 2.2.1, the one-prescribed-endpoint graceful-permutation
theorem. The official record used in the earlier reviewed node is
<https://summit.sfu.ca/item/2738>; its inspected PDF identity was 1,673,078
bytes with SHA-256
`5b1dd2c2751aa54363835194a8faa345a27dbd1954cdb6d855991a0b182485cb`.

Since `n=t+q`, the four exact quantified ranges are therefore

```text
d=3: n>=17       d=4: n>=17
d=5: n>=15       d=6: n>=15.                            (7)
```

These start immediately after the four finite ranges.

## Exact residual and family separation

The broad sorted residual predicate currently used in this campaign is

```text
2 <= a0 <= a1 <= a2 <= a3 <= a4,
a2 >= 3,
a4 >= a0+2,
```

minus the five Walecki families. Every member of (1) with `n>=5` satisfies
that residual predicate. Exactly three proved face members do not satisfy its
last inequality:

```text
(3,3,3,3,3), (3,3,3,3,4), (3,3,3,4,4).
```

Accordingly, this report proves the whole mathematical face but does not
misstate the whole face as a subset of that particular residual.

No profile in (1) is in a Walecki family. Families A, B, and D cannot have
their first three sorted coordinates all equal to three; family C at its only
possible leading value starts `(3,3,5)`; and `E_W` starts `(3,5,6)`.
Every face profile has at least three odd arms, whereas the reviewed
`F,E,G,H,K` families have at most one; `J` and `L` start with two
arms of length two. Thus this face is exactly separated from all previously
named positive families, not classified by absence of a search witness.

Every face profile is also refresh-terminal: the exact complement-refresh
length image requires `a0>=3` and `a1>=4`, while here `a1=3`.

## Exact computation and hostile replay

The 71 finite witnesses were found by a transient exact difference-first
graph solver in `topfive` mode, then replayed by an independent checker.
The search run completed every requested key:

```text
SAT=71
UNSAT=0
TIMEOUT=0
NODE_CAP=0
summed_entered_states=44116053
max_entered_states=16593989 at profile (3,3,3,15,15)
recorded_summed_solver_seconds=17.137706
final_audit_rerun_seconds=17.172785
```

Transient search provenance:

```text
/tmp/hubzero_spider_search.cpp
  bytes=5324
  sha256=5a69afb6e40499a895f4b78381dc8ed08eab0d9f20c0f83ca46bcf0a4b271d92
/tmp/hubzero_spider_search
  bytes=48968
  sha256=26e34c34586b44344b650bf11051db57c8366fab9968e3f8e037d85b87590b3f
compile:
  g++ -O3 -std=c++20 /tmp/hubzero_spider_search.cpp \
      -o /tmp/hubzero_spider_search
invocation schema:
  /tmp/hubzero_spider_search 3 3 3 d n CAP SECONDS topfive
```

The four fixed cracks were separately solved with their exact endpoint
constraint. A final no-cutoff rerun returned:

```text
d=3 t=10 endpoint=3  entered_states=1482918
d=4 t=9  endpoint=17 entered_states=5300619
d=5 t=8  endpoint=3  entered_states=10885320
d=6 t=7  endpoint=17 entered_states=5942132
SAT=4, total_entered_states=23610989, TIMEOUT=0, NODE_CAP=0
```

Transient crack-search provenance:

```text
/tmp/boundary_general.cpp
  bytes=6864
  sha256=afe353230f22c4ebec37b76f9deb27c2124c86a2a43899935076b44c54fc125d
/tmp/boundary_general
  bytes=30008
  sha256=845ce4add8c5888f0ef58b540874bbd5370fe2da58459c0256cffdad70c7c9be
compile:
  g++ -O3 -std=c++20 /tmp/boundary_general.cpp -o /tmp/boundary_general
invocations:
  /tmp/boundary_general 3 3 3 3 10 100000000 60 3
  /tmp/boundary_general 3 3 3 4 9  100000000 60 17
  /tmp/boundary_general 3 3 3 5 8  100000000 60 3
  /tmp/boundary_general 3 3 3 6 7  100000000 60 17
```

A standalone Python checker imports no project module. It checks the exact
71-key set; every length, label, difference, and TopFive-root condition; all
four crack pools and offset permutations; the four sharp Walecki ground
instances; a sampled coverage partition through `d<300,n<500`; and hostile
mutations of all four cracks.

```text
/tmp/check_terminal_face_complete.py
  bytes=11860
  sha256=195b1fcc3f7e4553b2d522cce7499bc5ee6e48c64a1b805ca154faf9c759900f

PASS
finite_certificate_count=71
finite_25_count=25
finite_low_ray_count=46
crack_count=4
mutation_rejections=4
finite_stream_sha256=efc5ea41d3e401057f9c666525ac24fdf3e8361f5399336a19ae475b0af97bef
crack_stream_sha256=c5e3c026d423c4e255bb71db11f98de48a94da559698ac9cf1f6d6a564f61a59
ground_stream_sha256=8aa81cc4e3ffafe644e0d0e0f33d2ce1d257940857d559199dfff1e25c154905
```

The hostile-scope conclusions are:

1. The 71 witnesses are complete explicit mathematical data; no SAT status is
   promoted to a proof.
2. The crack endpoint is included once as the first tail vertex, never
   duplicated at the concatenation.
3. The extreme endpoint cases are explicit Walecki paths; Gvozdjak is used
   only for a single non-extreme prescribed endpoint.
4. The four cracks are only hub-zero constructions, not asserted to be
   TopFive.
5. The quantified ranges meet the finite bases exactly, and the round-12
   range meets the 25-gap set exactly.
6. No Lean declaration, ProofGraph receipt, retained frontier mutation, or
   universal claim is inferred from this report.

## Exact remaining frontier

Within the `c=3` subface `(3,3,3,d,n)` there is no remaining profile:
theorem (1) covers every sorted pair `3<=d<=n`. This is not closure of the
whole `a0=a1=3` stratum.

The broader refresh-terminal problem remains open. In particular, this report
does not cover the genuinely three-parameter face

```text
(3,3,c,d,e), 4 <= c <= d <= e,
```

or exhaust the `a0=2` terminal side beyond the reviewed families. Those
are the next structural obligations before the five-arm premise, and hence
the universal six-arm spider theorem, can be claimed.
