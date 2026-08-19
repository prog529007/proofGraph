# Round 4 successor result: residual `C(p,q)` for `p >= 4`

Date: 2026-08-14 UTC

## Authority boundary

This is free-form mathematical discovery output for one exact machine-routed
successor node.  It creates no proof receipt, validation, activation, closure,
claim-status update, or other authority.  The universal route `C(p,q)` is **not
closed** by this report.

There is nevertheless proof-level progress below.  In particular, this report
proves `C(4,q)` for every `q >= 4` and proves thirteen other infinite fixed-`p`
slices.  Those arguments still require the project's independent promotion path
before they can affect an authoritative proof graph.  Bounded searches are kept
separate from those proofs.

The only durable output of this node is this Markdown report.  Search sources,
executables, logs, and undisplayed bulk witnesses were transient files under
`/tmp`; no witness corpus is silently presented as durable evidence.

## Exact routed input and context bindings

The selected object is route index 5 (zero based), with identifier

```text
residual-s222pq-cpq-construction
```

from the exact round-2 routing plan.  The identities read and checked by this
node are:

```text
round-2 routing plan
  runtime/spider_universal_second_campaign/frontier.routing.json
  9,565 bytes
  sha256 5708d4593a1957e16232681e3df1cae5710b1973c50f048baafac88b58feec1f

selected route, canonical JSON bytes
  1,006 bytes
  sha256 86c17b7533113eb0262ae9619c21f9f168052cd953ca69c9e003d3d36ef6a3be

declared residual source binding, independently recomputed canonical JSON
  548 bytes
  sha256 17215d8ba249d5752c90b58fe4117bfd66ec03053694def16018d02e7ec185d6

round-2 campaign snapshot
  runtime/spider_universal_second_campaign/campaign.snapshot.json
  6,655 bytes
  sha256 82e4819bf8a979b9d7c4dce6702247a29b4f4a3049f5e2c34fe6f63f5996ac8d

bound residual primary output
  runtime/spider_universal_round2/residual_s222pq.md
  17,656 bytes
  sha256 705d7b26b92071a1afb0d1916d014836d5ee39f3694af4ffad7a7d96f11d6800

bound residual research submission
  sha256 d35e77f80e571fc068e5b756b0da36a6c6e2472a83105830a63df53d060e5920
```

The residual file was byte-identical to its bound content-addressed object under
`runtime/spider_universal_second_campaign/content/v1/objects/sha256/70/`.

The following reviewed round-3 report was read only as contextual progress:

```text
runtime/spider_universal_round3/one_outlier_q_completion.md
  12,047 bytes
  sha256 9a639a0febf9eb7769322333b2a39e786ebea513d53f65969450619e402b97a8
```

It removes the `p=3` slice mathematically and records the published
arbitrary-endpoint graceful-path lemma used below.  It is not the source binding
for this route and is not treated as campaign authority.

## Exact target

For `4 <= p <= q`, put `n=p+q`.  The routed sufficient construction `C(p,q)`
asks for ordered blocks `P` and `Q`, of lengths `p` and `q`, which partition

```text
V_n = {4,5,...,n+2} union {n+5}
```

and whose hub-started differences (the hub has label `0`) partition

```text
D_n = {1,2,...,n-1} union {n+1}.
```

The bound round-2 source records a dependency from `C(p,q)` to the spider
target.  This node did not recheck or promote that bridge, so every theorem and
certificate asserted below is a statement about `C` only.

## First exact simplification: one sparse path through zero

If `P=(x_1,...,x_p)` and `Q=(y_1,...,y_q)`, form

```text
W=(x_p,...,x_1,0,y_1,...,y_q).
```

Then `C(p,q)` is equivalent to saying that `W` is a path whose vertex-label set
is

```text
{0,4,5,...,n+2,n+5},
```

whose edge-difference set is `D_n`, and in which `0` is `p` edges from one
endpoint and `q` from the other.  Reversing the left block proves both directions
of the equivalence.  This removes an artificial two-search presentation: the hub
is a prescribed internal zero of one exact sparse-label path.

## A one-parameter lift which proves whole `q`-rays

Define

```text
a(p) = floor(p/2) + 4.
```

Call `T(p)` the following finite statement.  There is a sequence
`R=(r_0,...,r_p)` such that

1. `r_0=0` and `R` permutes `{0,4,5,...,p+2,p+5}`;
2. `r_i < a(p)` exactly when `i` is even (so every edge crosses the cut at
   `a(p)`); and
3. its difference set is `{1,2,...,p-1} union {p+1}`.

### Lift lemma

For every `p >= 7`,

```text
T(p)  ==>  for every q >= p, C(p,q).
```

Proof: fix `q>=p`, put `n=p+q`, and map the nonzero entries of `R` by

```text
phi(x) = x       if x < a(p),
phi(x) = x + q   if x >= a(p).
```

Use `(phi(r_1),...,phi(r_p))` as the `p`-block.  Alternation across the cut
adds exactly `q` to every difference, so this block has difference set

```text
{q+1,q+2,...,q+p-1} union {q+p+1}
  = {q+1,...,n-1} union {n+1}.
```

Its labels are precisely the complement in `V_n` of the interval

```text
I={a(p),a(p)+1,...,a(p)+q-1}.
```

The only remaining differences are `{1,...,q}`.  Because `q>=p>=a(p)`, the
label `q` belongs to `I`.  The arbitrary-endpoint graceful-path lemma supplies a
graceful permutation of this `q`-term interval starting at `q`; use it as the
`q`-block.  Its hub edge is `q` and its internal differences are
`{1,...,q-1}`.  This proves the exact label and difference partitions required
by `C(p,q)`.

The endpoint input is the zero-indexed form of Gvozdjak's Lemma 2.2.1: a
graceful permutation of length `m` can start at any prescribed symbol in
`{0,...,m-1}`.  The reviewed round-3 report gives the primary thesis and
peer-reviewed corroborating citation.  This report does not promote that source
claim into graph authority.

### Exact `T(p)` certificates found here

Every row is a complete `R`, including its initial `0`.  Direct sorting proves
the three clauses of `T(p)`.

| `p` | `R` |
|---:|---|
| 9 | `[0,10,5,11,4,8,7,9,6,14]` |
| 14 | `[0,15,5,16,7,19,6,14,8,13,9,12,10,11,4]` |
| 15 | `[0,16,4,15,5,14,6,20,7,13,8,12,9,11,10,17]` |
| 16 | `[0,17,4,18,6,21,10,14,7,16,8,13,11,12,9,15,5]` |
| 17 | `[0,16,4,22,7,17,6,19,5,14,9,15,8,12,11,13,10,18]` |
| 18 | `[0,19,4,20,7,18,8,17,5,13,12,14,11,15,10,16,9,23,6]` |
| 19 | `[0,20,4,21,6,24,10,18,5,17,7,16,9,15,11,14,12,13,8,19]` |
| 20 | `[0,21,4,22,6,25,10,20,8,19,5,18,9,17,11,16,12,15,13,14,7]` |
| 21 | `[0,22,4,23,6,26,10,21,7,19,9,17,8,15,11,16,13,14,12,18,5,20]` |
| 22 | `[0,23,4,24,6,27,10,22,7,21,5,18,11,20,9,19,13,17,12,15,14,16,8]` |
| 23 | `[0,24,4,25,6,28,10,23,7,22,5,19,8,20,12,17,13,16,14,15,9,18,11,21]` |
| 24 | `[0,25,4,26,6,29,10,24,7,23,5,20,8,21,11,22,13,18,12,19,15,16,14,17,9]` |
| 25 | `[0,26,4,27,6,30,10,25,7,24,5,21,8,20,9,23,14,18,11,19,13,16,15,17,12,22]` |

Consequently, at proof level,

```text
C(9,q) holds for every q>=9,
C(p,q) holds for every q>=p and every 14<=p<=25.
```

These are thirteen infinite rays, not thirteen bounded sweeps.

## A complete symbolic construction for `p=4`

### The fixed four-block

For `q>=7`, use

```text
P_q = [q+5, 4, q+6, 6].
```

Here `n=q+4`, so its four differences are

```text
{q+5,q+1,q+2,q} = {n+1,n-3,n-2,n-4}.
```

The remaining labels and differences are

```text
labels      = {5} union {7,8,...,q+4} union {q+9},
differences = {1,2,...,q-1} union {q+3}.
```

After subtracting `5` from the remaining labels, it is enough to find a
`q`-term sequence which starts at `q-2`, permutes

```text
{0} union {2,3,...,q-1} union {q+4},
```

and has internal differences `{1,...,q-1}`.  Its translated first label is
`q+3`, which supplies the remaining hub difference.

### Uniform tail for every `q>=30`

Use the following normalized 17-term prefix:

```text
H_q = (
  q-2, 0, q-6, 3, q-1, 2, q-3, 4, q-4,
  6, q-5, 7, q-7, 8, q-8, 5, q+4
).
```

Its label set is exactly

```text
{0,2,3,4,5,6,7,8} union {q-8,q-7,...,q-1} union {q+4},
```

and its sixteen internal differences are exactly

```text
{q-16,q-15,...,q-1}.
```

Put `r=q-17`.  Since `q>=30`, `r>=13`.  Choose a graceful permutation
`B=(b_1,...,b_r)` of `{0,...,r-1}` which starts at `b_1=12`; the same
arbitrary-endpoint lemma supplies it.  Append the translate

```text
(b_1+9,...,b_r+9)
```

to `H_q`.  The prefix leaves exactly the label interval `{9,...,q-9}`.
The join has difference

```text
|(q+4)-(12+9)| = q-17,
```

and the suffix's internal differences are `{1,...,q-18}`.  Therefore the
complete normalized path has internal differences `{1,...,q-1}`.  Adding `5`
to every entry gives the required `q`-block.  Together with `P_q`, this proves
`C(4,q)` for every `q>=30`.

### Explicit bases `4<=q<=29`

For `q=4,5,6`, the complete blocks are:

```text
q=4: P=[9,13,6,8]    Q=[5,4,10,7]
q=5: P=[10,4,11,8]   Q=[5,9,7,6,14]
q=6: P=[11,4,12,8]   Q=[9,15,10,7,5,6]
```

For each `7<=q<=29`, take `P=P_q` above and take the following complete
`q`-block `Q`:

```text
q=7:  [10,16,11,7,9,8,5]
q=8:  [11,17,10,5,7,8,12,9]
q=9:  [12,5,11,7,9,8,13,10,18]
q=10: [13,5,12,9,11,7,8,14,19,10]
q=11: [14,5,15,9,12,20,13,8,10,11,7]
q=12: [15,5,16,7,13,21,14,9,12,8,10,11]
q=13: [16,5,17,7,15,22,13,8,14,10,11,9,12]
q=14: [17,5,18,7,16,9,15,23,13,8,12,14,11,10]
q=15: [18,5,19,7,17,8,15,9,14,11,10,12,16,24,13]
q=16: [19,5,20,7,18,8,17,25,13,16,9,15,10,14,12,11]
q=17: [20,5,21,7,19,8,18,9,17,10,16,11,15,12,14,13,26]
q=18: [21,5,22,7,20,8,19,9,17,10,16,11,15,18,27,13,14,12]
q=19: [22,5,23,7,21,8,20,9,19,28,13,18,10,17,11,14,12,16,15]
q=20: [23,5,24,7,22,8,21,9,20,11,19,29,13,18,12,15,16,14,10,17]
q=21: [24,5,25,7,23,8,22,9,21,10,19,11,18,12,17,14,15,13,30,20,16]
q=22: [25,5,26,7,24,8,23,9,22,10,21,31,13,20,11,19,14,18,12,15,17,16]
q=23: [26,5,27,7,25,8,24,9,23,10,22,12,21,32,13,20,14,19,11,15,18,16,17]
q=24: [27,5,28,7,26,8,25,9,24,10,23,11,21,12,20,13,33,22,16,19,14,18,17,15]
q=25: [28,5,29,7,27,8,26,9,25,10,24,11,23,34,13,22,12,20,14,21,16,19,15,17,18]
q=26: [29,5,30,7,28,8,27,9,26,10,25,11,24,13,35,23,14,22,12,19,15,21,16,18,17,20]
q=27: [30,5,31,7,29,8,28,9,27,10,26,11,25,12,23,13,36,24,15,22,14,20,16,21,18,19,17]
q=28: [31,5,32,7,30,8,29,9,28,10,27,11,26,12,25,37,13,24,14,23,15,22,16,21,17,20,18,19]
q=29: [32,5,33,7,31,8,30,9,29,10,28,11,27,12,26,14,25,38,13,23,15,24,17,22,16,20,19,21,18]
```

Each displayed row is a finite arithmetic certificate, not a reference to a
search success flag.  Combining the bases with the uniform tail proves

```text
for every q>=4, C(4,q).
```

## Independent checks and bounded evidence

A separately written C++17 checker independently validates the 26 displayed
`p=4` bases, all thirteen `T(p)` certificates, and the exact complement sets in
the lift lemma.  It also checked the symbolic `p=4` prefix identity for every
`30<=q<=10000`; this sweep is a stress test, while the universal result comes
from the displayed set calculation and endpoint theorem.

```text
PASS p4_bases=26 p4_prefix_q=30..10000 templates=13 template_lift_skeletons=52

/tmp/cpq_round4_verify.cpp
  7,049 bytes
  sha256 449744449180b2cfdc1088f0169321e1270af2e276a4975e6e4571464afcbe85

/tmp/cpq_round4_verify
  59,064 bytes
  sha256 45bb317c6aa237a9ba88edd7a50e25bd7583e1d53d5e44d42f9f3d375c0f084c
```

A direct exact DFS for `C` itself then checked the complete finite box

```text
4 <= p <= 25,  p <= q <= 40
```

of 583 pairs.  At a two-million-entered-node cap it returned 580 checked
witnesses, three cutoffs, and no completed failure.  The three cutoffs were
rerun at higher caps and all produced checked witnesses:

| `(p,q)` | entered nodes |
|---:|---:|
| `(4,29)` | 3,723,934 |
| `(6,37)` | 3,371,271 |
| `(9,40)` | 20,227,986 |

Thus all 583 pairs in that box are positive instances of `C`.  This is finite
evidence only.  The DFS's strict post-check is in the same executable; it is not
the independently authored checker above, and no bulk witness log is retained
as a proof corpus.

```text
/tmp/cpq_search.cpp
  2,172 bytes
  sha256 44cea10fc3144ad655229439578505220aa0b9f169cdc396d50b68e9f1eb3a3d

/tmp/cpq_search
  30,376 bytes
  sha256 9ed961f0eab6c05fe527be7d7af2adde141bca9515debc04e2eaf283e9ff6a97
```

The deterministic template search which first exposed `T(p)` was replayed
byte-for-byte.  It used a five-million-node cap per `p` and retained no hidden
certificate beyond the rows displayed above.

```text
/tmp/cpq_template_search.cpp
  1,898 bytes
  sha256 db2993b5ca7481a7a2ccaa19478fc7e9ee6e1ae30959fa3ffa20c9ca7ff9a7fb

/tmp/cpq_template_search
  25,656 bytes
  sha256 804fd166d950897790713c6975dc84017f5095e3b9dabcd1d4bbaaaa75ca88af

replayed output
  4,378 bytes
  sha256 efa1c90b989249df1ee6fbfc0c18b8bf35d17378333c45fb21d595310be326dd
```

All transient C++ was compiled with
`g++ (Ubuntu 15.2.0-16ubuntu1) 15.2.0`, using
`-std=c++17 -O3 -Wall -Wextra -pedantic`, on Linux
`7.0.0-15-generic x86_64`.

## What failed, and the exact remaining mathematical frontier

The consecutive-interval lift is strong but not equivalent to `C`.  The
template search completed negatively for

```text
p in {4,5,6,7,8,10,11,12,13}.
```

This refutes only those instances of the deliberately stronger `T(p)` ansatz;
it does not refute `C(p,q)`.  Indeed `p=4` is proved by the separate cracked-path
constructor above, and every tested `C` instance for the other values was
positive.  Search also found `T(p)` beyond the displayed range, but bounded
positive output is not a universal construction and is not promoted here.

The exact still-open portion of this routed node is now:

```text
prove C(p,q) for
  p in {5,6,7,8,10,11,12,13}, q>=p,
  and p>=26, q>=p.
```

Two sharply separated successor strategies result:

1. Prove a symbolic or inductive near-alpha path theorem `T(p)` for all
   sufficiently large `p` (the finite certificates show that this is the right
   strength for whole `q`-rays).
2. For the exceptional small `p`, build fixed-crack graceful permutations like
   the explicit `p=4` prefix-and-suffix construction, rather than forcing the
   false `T(p)` normal form.

No counterexample to `C` was found.  The search cutoffs and the failed stronger
templates carry no such negative meaning.

## Honest conclusion

The broad two-parameter route remains open, but it is substantially smaller.
This node proves the complete `p=4` ray, proves the `p=9` ray and every ray
`14<=p<=25`, and converts any future finite `T(p)` certificate into a theorem for
all `q>=p`.  It also verifies `C` throughout the 583-pair box
`4<=p<=25`, `p<=q<=40`.  The remaining work is the explicit set of small
exceptional rays plus a large-`p` near-alpha construction; none of these results
creates authority or closes the routed claim by itself.
