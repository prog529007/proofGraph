# Round-15 authority-inert closure of the exact `U_n=(2,2,3,4,n)` ray

Date: 2026-08-15 UTC

## Authority boundary and exact outcome

This is free-form mathematical discovery output. It is not a Lean theorem, a
ProofGraph evidence or validation receipt, an activation, a closure of a
ProofGraph claim, a typed-frontier update, or a campaign-status update. This
worker created no ProofGraph record or attempt and edited no core, Lean, test,
typed-frontier, campaign, or shared documentation file.

```text
authority=false
claim_status=null
proofgraph_records=0
proofgraph_attempts=0
```

The exact paper-level theorem established here is

```text
For every integer n >= 4, the five-arm spider
S(2,2,3,4,n) has a graceful labeling whose hub is labeled 0.    (1)
```

The round-13 exact inverse report proved that the whole ray

```text
U_n=(2,2,3,4,n), n>=4,
```

was outside the then-current union of positive families. For `4<=n<=18`,
this report displays fifteen complete certificates. For every `n>=19`, it
gives one fixed eleven-vertex crack joined to the already Lean-closed
endpoint-seven graceful-permutation family. The large construction is only
claimed hub-zero; its roots are not the largest five labels.

This closes one exact one-parameter ray. It does not close the whole `a0=2`
terminal face, `FiveArmHubZeroPremise`, the retained typed frontier, or the
universal six-arm theorem.

## Frozen inputs

The following exact bytes were reread before this report was frozen.

| Path | Bytes | SHA-256 |
|---|---:|---|
| `runtime/spider_universal_round13/terminal_a0_inverse_and_threshold_bases.md` | 20,800 | `df6f68077ab300c6f7a6e5ec9118bb8ff7bf0a403bde0ee989e733da23fb000e` |
| `runtime/spider_universal_round11/topfive_terminal_boundary_long_tail.md` | 12,268 | `5588a075450ab3a794d9acb3a67365491af18eeced33be72a804f4aa6854e6ba` |
| `runtime/spider_universal_round14/terminal_a0a1_three_cge4_alpha_forests.md` | 21,491 | `3f2d6e6b87040cbf5b71fde08070478f3f991d39bf718ca1bb8c909c06ff7aef` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointSevenFamily.lean` | 15,901 | `5930b0336e09638676b7f0c84cc997c4e917f5c30aadf1fa4cc60410bbfdbd3e` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TerminalBoundaryLongTail.lean` | 23,789 | `71eeb2feeedb5fd02dc1578e32b6665906c9e7c53bd834ae137d6dab1f294094` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFivePathCover.lean` | 16,044 | `6351f068b77dd4daa7b808862c50103268fa4ee717e9f4e024bd582d53bac224` |

The inherited Lean theorem
`endpointSevenGracefulFamily_closed` states constructively that, for every
`q>=8`, there is a permutation of `0,...,q-1` beginning at `7` whose
consecutive absolute differences are exactly `1,...,q-1`. This report uses
that already-closed theorem, not an unformalized arbitrary-endpoint path
premise.

## The quantified fixed crack for every `n>=19`

Put

```text
q=n-11,       H_j=q+j,       L_j=j.                     (2)
```

For `n>=19`, one has `q>=8`. Let `p_0,...,p_(q-1)` be any endpoint-seven
graceful permutation supplied by the inherited closed family, so

```text
{p_i}={0,...,q-1},       p_0=7,
{|p_i-p_(i+1)|}={1,...,q-1}.                            (3)
```

Translate it upward by eleven:

```text
P_q=[p_0+11,...,p_(q-1)+11].                            (4)
```

Thus `P_q` uses exactly `11,...,q+10`, starts at `18`, and retains the
internal differences `1,...,q-1`. Starting every arm at the hub `0`, use the
five blocks

```text
[H_22,L_1]
[H_20,L_2]
[H_19,L_4,H_21]
[H_16,L_8,H_13,L_3]
[H_14,L_7,H_11,L_10,H_12,L_9,H_15,L_6,H_17,L_5,H_18] ++ P_q.   (5)
```

The first four lengths are `2,2,3,4`. The fifth block has eleven crack
vertices and `q` tail vertices, hence length `11+q=n`. The first entry of
`P_q`, namely `18`, occurs only in the tail; it is not a duplicated endpoint
in (5).

### Exact label partition

The high offsets occurring before the tail are

```text
22,20,19,21,16,13,14,11,12,15,17,18,
```

which are exactly `11,...,22`. The outside low labels are

```text
1,2,4,8,3,7,10,9,6,5,
```

which are exactly `1,...,10`. Therefore the three disjoint label intervals

```text
low:   1,...,10
tail:  11,...,q+10
high:  q+11,...,q+22                                  (6)
```

partition `1,...,q+22`. Since the target spider has

```text
2+2+3+4+n = n+11 = q+22
```

edges, (6) is exactly the required non-hub label range.

### Exact difference partition

Include each hub edge and the seam from `H_18` into the first tail label
`18`. After subtracting `q`, the five rows of crack differences are

```text
[22,21]
[20,18]
[19,15,17]
[16,8,5,10]
[14,7,4,1,2,3,6,9,11,12,13,0].                        (7)
```

They are exactly `0,...,22`. The last zero comes from

```text
|(q+18)-18|=q.
```

Consequently the hub, fixed-arm, prefix, and seam differences are exactly

```text
q,q+1,...,q+22.                                        (8)
```

By (3)--(4), the remaining tail differences are exactly `1,...,q-1`.
Equations (8) and (3) therefore partition `1,...,q+22`, with no missing or
repeated difference. Together with (6) and the exact arm lengths, this proves
a graceful labeling of `S(2,2,3,4,n)` with hub literally zero for every
`n>=19`.

The five roots of (5) are

```text
H_14,H_16,H_19,H_20,H_22,
```

so the quantified theorem is deliberately not asserted to be a TopFive path
cover.

## Complete finite interval `4<=n<=18`

The hub `0` is omitted below and blocks are separated by `|`. Every row has
the exact requested block lengths, labels `1,...,n+11`, and hub plus internal
differences `1,...,n+11`. In fact, all fifteen finite witnesses also have the
stronger TopFive root set.

```text
n=4:  15,9|12,4|11,1,10|14,7,6,2|13,8,5,3
n=5:  16,10|14,9|13,5,4|12,1,11,2|15,8,6,3,7
n=6:  16,9|15,10|17,11,3|13,1,12,2|14,5,6,8,4,7
n=7:  18,11|16,10|15,6,5|17,9,7,4|14,1,13,2,12,8,3
n=8:  19,12|17,11|18,10,6|16,7,5,8|15,1,14,2,13,3,4,9
n=9:  19,11|18,12|17,7,10|20,13,4,6|16,1,15,2,14,3,8,9,5
n=10: 21,13|18,8|20,11,6|19,12,9,7|17,1,16,2,15,3,14,10,4,5
n=11: 20,13|19,9|21,12,6|22,14,11,7|18,1,17,2,16,3,15,4,5,10,8
n=12: 22,13|21,14|23,15,5|20,9,11,6|19,1,18,2,17,3,16,4,10,7,8,12
n=13: 24,15|22,14|23,13,8|21,10,7,6|20,1,19,2,18,3,17,4,16,12,5,11,9
n=14: 25,16|23,15|24,14,10|22,11,8,9|21,1,20,2,19,3,18,4,17,5,7,12,6,13
n=15: 25,15|24,16|23,11,10|26,17,6,12|22,1,21,2,20,3,19,4,18,5,8,13,9,7,14
n=16: 27,17|25,16|26,15,10|24,12,11,8|23,1,22,2,21,3,20,4,19,5,18,14,6,13,7,9
n=17: 28,18|26,17|27,16,11|25,13,12,9|24,1,23,2,22,3,21,4,20,5,19,6,10,8,14,7,15
n=18: 28,17|27,18|26,13,10|29,19,7,14|25,1,24,2,23,3,22,4,21,5,20,6,11,9,15,16,8,12
```

The canonical small stream replaces `n=` by `n:`, removes the display
alignment spaces, joins rows by LF, and has no terminal LF. Its exact identity
is

```text
small_certificate_count=15
small_stream_bytes=893
small_stream_sha256=
d7087a761b8b052d6be381ffccc6d848f7d061753a7ce63107b98ad6a21146ba
```

The finite solver classified all fifteen targets `SAT`, with no timeout or
node cap:

```text
SAT=15
UNSAT=0
TIMEOUT=0
NODE_CAP=0
entered_states=3157311
max_entered_states=1235739 at n=18
```

Removing the variable ` seconds=...` field from each solver line, retaining
the final LF on the fifteen-line stream, gives SHA-256

```text
b1b4e9b419fbf0446efe6abb74b4d4fb80ea73a6ccb4f86de0baf6dd3e39771a.
```

The complete displayed certificates, rather than aggregate `SAT` statuses,
are the finite mathematical evidence.

## Exact residual and inherited-family separation

The broad sorted residual has

```text
2<=a0<=a1<=a2<=a3<=a4,       a2>=3,       a4>=a0+2,
```

and removes the five Walecki profile families. Every `U_n`, `n>=4`, satisfies
the broad conditions. Walecki A, C, and E cannot have two initial arms equal
to two. At their only possible minimum-two parameter, Walecki B and D begin
`(2,3,...)`, not `(2,2,...)`. Hence

```text
U subset R.                                             (9)
```

The exact old-union separation from the frozen round-13 inverse report can
also be reconstructed directly.

* `F` has one odd arm. For odd `n`, `U_n` has two. For even `n`, `F` starts
  with only one length-two arm and its generators only increase lengths,
  while `U_n` has two length-two arms.
* `E` is all-even, while `U_n` has one or two odd arms.
* `G` and `H` have at most one length-two arm.
* `K_0=(2,2,4,4,18)` has third coordinate four, and every later `K_t` has no
  length-two arm.
* `L_m=(2,2,3,3,m)` has fourth coordinate three rather than four.
* `T_J` has two odd arms, excluding even `n`. For odd `n`, its three even raw
  blocks descend from lengths `2,2,24`; the length-24 block never decreases,
  whereas the even arms of `U_n` are exactly `2,2,4`.

Thus `U` is disjoint from the exact round-13 old union
`F union E union G union H union K union L union T_J`. The three subsequent
terminal alpha forests `T_0,T_3,T_4` have respectively zero, three, and four
odd arms, while `U_n` has one or two, so they are also disjoint. The complete
`(3,3,3,d,n)` face and the four round-14 `A_2,...,A_5` forests have minimum
arm three, separating them from `U`'s minimum arm two.

These are predicate-level set separations for the named inherited families,
not conclusions drawn from failure of a solver to find a witness. The new
positive theorem (1) supersedes `U` as an obstruction ray to those families,
but it does not revise any retained typed-frontier artifact.

## Exact search, checker, and mutation provenance

The fixed crack was found by a standalone exact offset search specialized to
the four fixed arm lengths `(2,2,3,4)`. It assigned the low labels, high
offsets, and all normalized differences and used the signed terminal-sum
identity as a pruning equation. The successful invocation was

```text
/tmp/u_boundary_crack 11 7 1000000000 60
SAT t=11 A=11 endpoint_index=7 endpoint_value=18 nodes=3826
blocks=H22,L1|H20,L2|H19,L4,H21|H16,L8,H13,L3|
H14,L7,H11,L10,H12,L9,H15,L6,H17,L5,H18,L18
```

Here the final `L18` is the tail endpoint used only by the search model. In
the mathematical display (5), that same vertex is the first entry of `P_q`
and is not duplicated.

```text
/tmp/u_boundary_crack.cpp
  bytes=6624
  sha256=baf63fadeb8af6ccfddbb3a771f534d86994000a62d9356e023fd1f579e86fcb
/tmp/u_boundary_crack
  bytes=26408
  sha256=c9cbfac03143d6a7b0b2524574562b998010ffed78596ffcf09ae9ba804faa8c
compiler=g++ (Ubuntu 15.2.0-16ubuntu1) 15.2.0
```

The finite certificates came from the already retained exact hub-zero spider
solver:

```text
/tmp/hubzero_spider_search.cpp
  bytes=5324
  sha256=5a69afb6e40499a895f4b78381dc8ed08eab0d9f20c0f83ca46bcf0a4b271d92
/tmp/hubzero_spider_search
  bytes=48968
  sha256=26e34c34586b44344b650bf11051db57c8366fab9968e3f8e037d85b87590b3f
```

A standalone Python checker imported no project module. It checked all
fifteen finite certificates, including their stronger TopFive root sets. It
checked the symbolic high, low, and difference partitions in (6)--(7). It
independently reconstructed the exact endpoint-seven family from its fifteen
base permutations and fifteen-label recurrence, then instantiated and checked
the complete spider construction for every `q=8,...,1000`. Finally, it
swapped the low leaves `L_1,L_2` between the two length-two blocks while
preserving the label set and required the mutated certificate to fail the
difference check.

```text
/tmp/u_boundary_check.py
  bytes=6101
  sha256=9f42a72f2bee2c8363c6f3f7eef326eb08408c2581fba1d408fc41721729c913
python=3.14.4

PASS
small_certificate_count=15
small_stream_bytes=893
small_stream_sha256=d7087a761b8b052d6be381ffccc6d848f7d061753a7ce63107b98ad6a21146ba
symbolic_high_offsets_sha256=75179bdda32f2c988a37a665786d7687cc95268f5250e8900fa48569980c397e
symbolic_low_labels_sha256=23fcdf861c525ac8f9713540783513cc300c4971ba836f9906ea8c50cb59700d
offset_stream_sha256=882326fe037c965ca2d0048af9432fcbc811bc7d46764932f0ef3cf73c3121c9
ground_q8_sha256=8cf4559476ec6dc3f656d0c1a5b998ab6d44647885c864fb49e8560c08b0cf2d
large_instances_checked=993
large_q_range=8..1000
mutation_low_swap_rejected=true
```

The checker output, including its final LF, has SHA-256
`e393380868f1631014a381fd763c7dc00a901b60849f961f16530239b63a27d4`.
These executions are transcription and falsification telemetry. The infinite
argument is the exact symbolic partition (2)--(8) combined with the inherited
closed endpoint-seven theorem.

## Exact nonclaims and formalization surface

No assertion here says that the quantified certificate is TopFive, that any
profile outside `U` is graceful, or that the terminal face is exhausted. No
search cutoff is classified as negative evidence. No status or authority
field has changed.

A direct Lean formalization can mirror the already reviewed
`TerminalBoundaryLongTail.lean` proof:

1. define the sorted spider `(2,2,3,4,n)` and kernel-check the fifteen finite
   certificates;
2. translate an endpoint-seven permutation by eleven;
3. define the four fixed blocks and eleven-entry long prefix in (5);
4. prove the exact label permutation (6) and difference permutation (7);
5. derive the large theorem for `n>=19` from
   `endpointSevenGracefulFamily_closed`, then split at `n=18`.

That would turn (1) into a checked Lean theorem without adding a new premise.
Until such a module is reviewed, this report remains authority-inert
paper-level research.
