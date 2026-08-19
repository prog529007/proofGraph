# Round-11 authority-inert boundary attack: a finite crack closes the full `L_n` obstruction

Date: 2026-08-15 UTC

## Authority boundary and exact outcome

This is free-form mathematical discovery output.  It is not a Lean theorem, a
ProofGraph evidence or validation receipt, an activation, a closure, or a
claim-status update.  This worker created no ProofGraph records and edited no
core, Lean, test, typed-frontier, campaign, or shared documentation file.

```text
authority=false
claim_status=null
proofgraph_records=0
proofgraph_attempts=0
```

The round-ten report isolated the infinite complement-refresh terminal family

```text
L_n = (2,2,3,3,n),  n >= 4.
```

It exhibited TopFive covers only on the proper subray
`J_t=L_(24+32t)`.  This node proves at paper level the stronger statement

```text
Every L_n, n >= 4, has a graceful labeling whose hub is 0.       (1)
```

For `4 <= n <= 18`, fifteen complete TopFive certificates are displayed and
independently checked.  For every `n >= 19`, one fixed eleven-vertex crack is
joined to an arbitrary-endpoint graceful path.  The resulting labeling is
hub-zero but deliberately not TopFive.  Thus (1) implements the weaker-normal-
form alternative explicitly proposed at the end of round ten.

This is a uniform boundary theorem, not another congruence ray: it contains
every integer `n >= 4`, and in particular strictly subsumes `J`.  It does not
cover every profile with `a0=2` or `a0=a1=3`, does not prove the remaining
successor, `FiveArmHubZeroPremise`, or the universal six-arm theorem.

## Frozen context

| Path | Bytes | SHA-256 |
|---|---:|---|
| `runtime/spider_universal_round10/topfive_refresh_exhaustion.md` | 18,069 | `072fe4d8113dee5edd7b83981473005060f45a63fa773ceaee0a1e50eb1fe48c` |
| `runtime/spider_universal_round9/topfive_successor_discovery.md` | 22,880 | `bc1bf5a79da54be30d72efa798a1481635f21359ca8b2763bdd4388059ed1e84` |
| `runtime/spider_universal_round6/topfive_literature.md` | 14,963 | `1a80f19e882d5bfab79d8fadc2c33ebf0548745df60c8382f7e19e2c7659eec8` |
| `runtime/spider_universal_round5/five_arm_core_frontier.md` | 21,094 | `f4c50273b8ef125fcadb39002a312a94cdfdf482d35d5a09d1608e7fae49d50e` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/HubZeroReduction.lean` | 7,937 | `6e310ff58011759017aae450d97c9679c821724c151d74e708295311935350d1` |

The only external theorem used is Gvozdjak, *On the Oberwolfach Problem for
Cycles with Multiple Lengths*, PhD thesis, Simon Fraser University (2004),
Lemma 2.2.1: for every path order `q` and every non-extreme label `r`, a
graceful permutation of `1,...,q` exists with endpoint `r`.  The official
record is <https://summit.sfu.ca/item/2738>.  The exact PDF inspected locally
had 1,673,078 bytes and SHA-256
`5b1dd2c2751aa54363835194a8faa345a27dbd1954cdb6d855991a0b182485cb`.

## A reusable finite-crack bridge

The construction is easiest to state in a form that can be reused on other
terminal profiles.  Fix four arm lengths `b0,...,b3` with sum `S`, and a long
arm of length `n`.  Choose a nonnegative crack length `t <= n`, and put

```text
q = n-t,
Q = S+t,
A = 1 + floor(t/2) + sum_i floor(b_i/2).                (2)
```

Reserve an interval of `q` labels

```text
A, A+1, ..., A+q-1                                      (3)
```

for a graceful permutation forming the tail of the long arm.  Its internal
differences are `1,...,q-1`.  The remaining labels split exactly into

```text
low labels  1,...,A-1,
high labels q+A,...,q+Q.                                (4)
```

The count in (2) is forced by alternating high and low labels from the hub:
the four fixed arms and the first `t` vertices of the long arm contain exactly
`A-1` low positions.  The endpoint in (3) is at depth `t+1`, hence is low if
`t` is odd and high if `t` is even.

Suppose one finite bipartite crack assigns the labels in (4), plus one endpoint
of (3), to the four complete arms and the first `t+1` vertices of the long arm
so that, writing a high label as `q+h`, its hub and internal differences are
exactly

```text
q+0, q+1, ..., q+Q.                                     (5)
```

If the endpoint label in (3) has normalized index `r`, any graceful
permutation of `0,...,q-1` with endpoint `r` completes the construction.
Indeed, (3)--(4) partition all non-hub labels, while its tail differences
`1,...,q-1` and the crack differences (5) partition all edge differences.
The hub stays literally `0`.

This is a quantified bridge once the finite crack is displayed.  It is not a
search-to-theorem inference.  Search may locate the finite crack, but the two
range partitions above are the proof for every later long-arm length.

## The exact crack for `(2,2,3,3,n)`

Take

```text
(b0,b1,b2,b3) = (2,2,3,3),
S = 10,
t = 11,
q = n-11,
Q = 21,
A = 10.                                                 (6)
```

Write `H_j=q+j` and `L_j=j`.  The following five blocks start at hub `0`.
The symbol `P_q` denotes a graceful permutation of the interval
`10,...,q+9` whose first entry is `17`; its first entry is written only as the
first entry of `P_q`, not duplicated.

```text
[H_21, L_1]
[H_15, L_3]
[H_16, L_5, H_18]
[H_19, L_2, H_20]
[H_14, L_4, H_13, L_6, H_12, L_7, H_11, L_8,
 H_10, L_9, H_17] ++ P_q.                               (7)
```

The first four lengths are `(2,2,3,3)`.  The last block has eleven entries
before `P_q` and `q` entries in `P_q`, hence length `11+q=n`.

### Exact label partition

The high offsets in (7) are

```text
21,15,16,18,19,20,14,13,12,11,10,17,
```

which are exactly `10,...,21`.  The outside low labels are exactly
`1,...,9`.  The tail labels are `10,...,q+9`.  Consequently (7) uses every
label in

```text
1,...,q+21 = 1,...,n+10
```

exactly once.

### Exact difference partition

Including each hub edge, the five fixed difference-offset rows, after
subtracting `q`, are

```text
[21,20]
[15,12]
[16,11,13]
[19,17,18]
[14,10,9,7,6,5,4,3,2,1,8,0].                           (8)
```

They are exactly `0,...,21`.  Thus the fixed crack uses precisely
`q,...,q+21`.  The graceful tail uses precisely `1,...,q-1`.  Their union is

```text
1,...,q+21 = 1,...,n+10,
```

so (7) is a hub-zero graceful labeling.

For `q=8`, use the explicit Walecki tail

```text
P_8 = [17,10,16,11,15,12,14,13].                        (9)
```

For every `q>=9`, translate Gvozdjak's Lemma 2.2.1 labeling on `1,...,q`
with endpoint `8` upward by nine.  It becomes a graceful permutation of
`10,...,q+9` with endpoint `17`.  Equations (6)--(9) therefore prove (1) for
every `n>=19`.

At `n=19`, the complete certificate from (7) and (9), serialized by joining
entries with commas and blocks with `|`, has SHA-256

```text
13e2965e4721d8f68f6f1616ce6af4614b3caf51499f8a92af3b8ca37aef3b7c
```

The roots of (7) are generally
`{q+14,q+15,q+16,q+19,q+21}`, not the consecutive top five.  This is why the
result is honestly classified as a weaker hub-zero normal form and not as
`TopFivePathCover`.

## Complete finite base `4 <= n <= 18`

Each line below is a complete TopFive certificate; blocks are delimited by
`|`.  These certificates make the finite base mathematical data rather than
an aggregate solver claim.

```text
n=4:  12,8|10,1|14,9,2|11,3,6|13,7,5,4
n=5:  15,9|13,8|12,4,3|11,1,10|14,7,5,2,6
n=6:  16,10|15,8|14,9,7|13,5,4|12,1,11,2,6,3
n=7:  15,10|14,5|17,11,3|16,9,6|13,1,12,2,4,8,7
n=8:  18,11|16,10|17,9,4|15,6,7|14,1,13,2,12,8,5,3
n=9:  19,12|18,10|17,11,8|16,7,6|15,1,14,2,13,3,5,9,4
n=10: 18,12|17,7|20,13,4|19,11,10|16,1,15,2,14,3,8,6,9,5
n=11: 21,13|18,8|20,11,6|19,12,9|17,1,16,2,15,3,14,10,4,5,7
n=12: 22,14|20,13|21,12,6|19,9,11|18,1,17,2,16,3,15,4,8,7,10,5
n=13: 22,13|21,14|23,15,5|20,9,12|19,1,18,2,17,3,16,4,10,8,7,11,6
n=14: 24,15|22,14|23,13,7|21,10,9|20,1,19,2,18,3,17,4,16,12,5,8,6,11
n=15: 25,16|23,15|24,14,10|22,11,9|21,1,20,2,19,3,18,4,17,5,8,7,12,6,13
n=16: 24,16|23,11|26,17,6|25,15,12|22,1,21,2,20,3,19,4,18,5,10,8,9,13,7,14
n=17: 27,17|26,15|25,16,11|24,12,9|23,1,22,2,21,3,20,4,19,5,18,14,6,13,7,8,10
n=18: 28,18|26,17|27,16,12|25,13,10|24,1,23,2,22,3,21,4,20,5,19,6,11,9,8,14,7,15
```

The canonical stream obtained by prefixing each line's certificate with
`n:` and joining with newlines, without a terminal newline, has

```text
small_certificate_count=15
small_stream_sha256=550b8b6a79b8624cebb46f7f78cf7a8cf0c397426050d29bf737ff1e661779cc
```

## Exact residual and family separation

For `n>=4`, `L_n` is sorted, its third coordinate is `3`, and its largest
coordinate satisfies `n>=2+2`; hence it satisfies the broad residual
conditions.  It is not Walecki A, C, or E because those cannot start with two
arms of length two.  At the only possible first coordinate `2`, Walecki B and
D have second coordinate `3`, not `2`.  Therefore

```text
L subset R.                                              (10)
```

Every `L_n` has two odd arms when `n` is even and three when `n` is odd.
The inherited alpha and refresh families `F,E,G,H,K` have respectively one,
zero, at most one, at most one, and at most one odd arm.  Thus

```text
L intersection (F union E union G union H union K) = empty.  (11)
```

Finally,

```text
J_t = L_(24+32t),
```

so `J` is a proper subset of `L`.  If this paper-level route is independently
reviewed and retained, the honest mixed-normal-form successor is

```text
R minus (F union E union G union H union K union L),      (12)
```

not a claim that the pure TopFive successor has been proved.  Positive
membership in `L` is the exact tuple equation in (1); absence of a witness is
not used as a negative inference.

## Search, independent checking, and falsification

The finite crack was found by an exact bipartite offset search.  `SAT` meant a
complete assignment of every low label, high offset, and difference offset;
cutoffs were never classified as `UNSAT`.  The displayed assignment (7)--(8),
not the search status, is the quantified proof.

The fifteen small certificates were emitted by the retained exact solver:

```text
/tmp/hubzero_spider_search.cpp
  5,324 bytes
  sha256 5a69afb6e40499a895f4b78381dc8ed08eab0d9f20c0f83ca46bcf0a4b271d92

/tmp/hubzero_spider_search
  sha256 26e34c34586b44344b650bf11051db57c8366fab9968e3f8e037d85b87590b3f

SAT=15
UNSAT=0
TIMEOUT=0
NODE_CAP=0
entered_states=1300870
max_entered_states=375166 at n=17
```

A standalone Python checker imported no project module.  It checked every
small certificate's exact arm lengths, label range, difference range, and
top-five roots.  Separately, it checked the symbolic high/low and offset
partitions in (7)--(8), instantiated and checked the full `n=19` certificate,
and required a label-preserving low-seam swap to fail.  It returned

```text
small_certificate_count=15
small_stream_sha256=550b8b6a79b8624cebb46f7f78cf7a8cf0c397426050d29bf737ff1e661779cc
ground_n19_sha256=13e2965e4721d8f68f6f1616ce6af4614b3caf51499f8a92af3b8ca37aef3b7c
offset_stream_sha256=42def4f816c7e3b76db5bf9c2693937fc340ca3cbc04d3201f53a1c3c31f7e3a
mutation_swap_rejected=true
```

The checker had 4,024 bytes and SHA-256
`703c065d91d9d4ac4ccfa97a3b2b0ec8ff3c3bd86b7ca2123816bd9609696020`.
These checks are transcription and falsification telemetry.  The infinite
argument is the displayed crack plus the published arbitrary-endpoint path
lemma.

## Exact remaining boundary and next structural target

This node removes the specific infinite obstruction used in round ten to
prove that complement refresh cannot exhaust the frontier.  It also gives a
general finite-crack bridge for every ray with four fixed arms and a varying
last arm.  What it does not do is make the family of four-arm cracks finite:
the terminal sets

```text
(2,b,c,d,e),
(3,3,c,d,e)
```

still have several independently unbounded coordinates.

The next decisive target is therefore a recurrence on the finite cracks in
(2)--(5), preferably one which increases selected fixed-arm lengths while
preserving their normalized offset labeling.  Such a recurrence, combined
with the arbitrary-endpoint tail bridge for dominant last arms and inverse
complement refresh for the interior, could turn the terminal boundary into a
finite basis.  No such recurrence is claimed here.  Until it exists, there is
real structural progress and a clearer route, but no justified finite ETA for
the universal six-arm theorem.
