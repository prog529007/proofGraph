# Round-2 untrusted research node: five-arm literature verification

Date: 2026-08-14 UTC

## Authority boundary

This is an open-ended research-worker output. It is not a proof artifact, a
validator receipt, a closure record, or mathematical authority. It does not
change the status of either `FiveArmHubZeroPremise` or the universal six-arm
root. The finite computations below were transient bug-finding checks; no
execution receipt or witness corpus was retained.

## Outcome

The two infinite hub-zero-positive subregions reported in the first campaign
survive an independent source and formula audit:

1. Every sorted five-arm profile with minimum arm length at least two and
   spread at most one has a hub-zero graceful labeling. The paper's theorem
   states ordinary gracefulness, but its *odd-number-of-legs proof* explicitly
   constructs a graceful labeling with the center labeled zero. Specializing
   that construction to five legs gives the needed pin.
2. Every sorted profile `(2,2,2,2,L)`, `L >= 2`, has a hub-zero graceful
   labeling. Here the cited theorem itself explicitly states that the center is
   labeled zero.

The first campaign's specialized formulas agree with the primary sources. The
only precision worth adding is that a canonical near-uniform parameterization
should take `m` to be the minimum arm length and use `r=0` for an all-equal
profile. Allowing `r=5` is mathematically valid but redundantly describes the
same all-equal profiles with a smaller `m`.

## Declared local context

The following pre-existing repository files were read as context, not treated
as independent mathematical evidence:

- `runtime/spider_universal_first_campaign/five_arm_hub_zero_followup.md` —
  the untrusted report whose two literature claims were rechecked;
- `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/HubZeroReduction.lean`
  — the exact five-arm scope and `IsHubZeroGraceful` target;
- `spider_pack/lean/ProofGraphSpiders/Spider.lean` — `armEdges`,
  `GracefulCertificate`, `edgeDifference`, and `ExactRange` semantics; and
- `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/UniformTwoRoute.lean`
  — an existing singleton alignment check, used only as a convention sanity
  check.

## Primary sources actually consulted

### Bahls--Lake--Wertheim

Patrick Bahls, Sara Lake, and Andrew Wertheim, *Gracefulness of families of
spiders*, Involve 3 (2010), no. 3, 241--247,
[DOI 10.2140/involve.2010.3.241](https://doi.org/10.2140/involve.2010.3.241).
The publisher's [primary PDF](https://msp.org/involve/2010/3-3/involve-v3-n3-p01-p.pdf)
was used, especially Theorem 1 on page 241 and the odd-leg construction on
pages 242--244. On 2026-08-14 the fetched PDF was 502,126 bytes with SHA-256
`72b18f659409cc8290ca6b0beff20d359746a2e25005450bee0a6b7c930c2048`.

### Shan--Zhong

Songling Shan and Yucheng Zhong, *Graceful Labeling of Two Families of
Spiders*, arXiv:2605.14295. I consulted the
[arXiv record and version history](https://arxiv.org/abs/2605.14295), the
[v1 PDF](https://arxiv.org/pdf/2605.14295v1), and both the
[v2 PDF](https://arxiv.org/pdf/2605.14295v2) and
[v2 HTML](https://arxiv.org/html/2605.14295v2#ThmTHM4). The formula proof is
in [Section 3](https://arxiv.org/html/2605.14295v2#S3.3). On 2026-08-14 the
fetched v1 PDF was 381,097 bytes with SHA-256
`7650886a6dcfccaefb0e6219a6b550f3f8ff1c28af8f7607c699162944509a20`;
the fetched v2 PDF was 381,044 bytes with SHA-256
`ff93c4587735be31f7339e17b5c7472696b83ec1bf852c807ec07d7a376fe36f`.
The theorem and formula passages used here occur in both versions. The
version-pinned v2 URLs should be used for a future source lock.

No secondary rendering or citation summary was relied upon to establish either
mathematical claim.

## Exact campaign target and the translation burden

For a sorted five-arm spider with lengths

```text
2 <= a0 <= a1 <= a2 <= a3 <= a4,
```

put `M=a0+a1+a2+a3+a4`. The campaign asks for a list in deterministic order

```text
[hub, arm-0 outward, arm-1 outward, ..., arm-4 outward]
```

whose head is zero, whose entries contain each of `0,...,M` exactly once, and
whose edge differences contain each of `1,...,M` exactly once. Thus a paper
labeling of the abstract spider is not definitionally a campaign certificate:
one must transport it to the sorted arm order and then prove the two
`ExactRange` obligations.

Mathematically, that transport is harmless. A five-arm spider has `M+1`
vertices. An injective graceful labeling into `[0,M]` therefore uses every
label in `[0,M]`, and permuting whole arms preserves the label and edge-
difference multisets. These cardinality and arm-permutation steps are inferred
bridges to the project's representation; neither paper states them in the
project's list language.

## Region A: five near-uniform arms

### What the paper states

Bahls--Lake--Wertheim Theorem 1 states:

> A spider with `l` legs, each of length in `{m,m+1}` for some `m >= 1`, is
> graceful.

That theorem statement does not promise a particular center label. Its proof
splits on the parity of `l`. In the odd case it explicitly starts with
`phi(center)=0`, gives a closed formula for every other vertex, and proves that
the resulting labeling is graceful. The even case removes a leg and grows it
back through label complementations; it must not be cited as a general
hub-zero theorem. Our specialization uses `l=5`, so only the odd case applies.

Let `r` of the five arms have length `m+1`, list those longer arms first as in
the paper, let `N=5m+r`, number paper arms by `i=1,...,5`, and number depth
from the hub by `j`. The paper's odd-leg formula specializes to

```text
phi(i,j) = N - (i-1)/2 - 5(j-1)/2       if i,j are odd
phi(i,j) = N - 2 - i/2 - 5(j-2)/2       if i,j are even
phi(i,j) = i/2 + 5(j-1)/2               if i is even, j is odd
phi(i,j) = 2 + (i+1)/2 + 5(j-2)/2       if i is odd, j is even.
```

Every quotient is integral in its displayed parity branch.

### Exact intersection with the campaign scope

For a sorted campaign profile satisfying `a4 <= a0+1`, set `m=a0`. Every arm
then has length `m` or `m+1`. In the nonuniform case let `r` be the number of
trailing `m+1` arms, so `1 <= r <= 4`; in the uniform case take `r=0`.
The paper numbers the `r` long arms first, while the campaign numbers the
short arms first. If `B1,...,B5` are the paper's outward label blocks, the
campaign certificate uses

```text
[0] ++ B_(r+1) ++ ... ++ B_5 ++ B_1 ++ ... ++ B_r.
```

This is the exact missing arm-order transport. It changes neither the set of
vertex labels nor any within-arm or hub-edge difference.

Directly supported by the primary paper:

- the general `{m,m+1}` gracefulness theorem;
- the displayed odd-leg formula;
- `phi(center)=0` in the odd-leg construction; and
- proof that this formula is graceful.

Inferred for the project:

- specializing the odd construction to five arms;
- restricting `m` from `m>=1` to the campaign's `m>=2`;
- reordering long-first paper blocks into nondecreasing campaign order; and
- translating the graceful map into the list-based `ExactRange` predicates.

Consequently the exact promotable subregion is

```text
NearUniform(spider) := spider.l4 <= spider.l0 + 1.
```

The first campaign's formula for this region is correct.

## Region B: four two-edge arms and one arbitrary arm

### What the paper states

Shan--Zhong Theorem 4 states:

> A spider with one leg of arbitrary length and all other legs of length at
> most two has a graceful labeling whose center is labeled zero.

Unlike Region A, the hub pin is part of the theorem statement itself. The
proof first reduces length-one secondary legs to length-two secondary legs by
adding appropriately labeled hub leaves. It then gives an explicit formula
when all but one leg have length exactly two.

### Exact intersection with the campaign scope

Every campaign arm has length at least two. Therefore, among sorted five-arm
profiles, the theorem's hypothesis intersects the campaign scope exactly in

```text
(2,2,2,2,L),  L >= 2.
```

Use the paper's notation with four short arms (`s=4`), arbitrary arm length
`L`, and `M=L+8`. For `i=1,...,4`, the outward labels on short arm `i` are

```text
(M-(2i-1), 2i-1)       if L is odd,
(M-2(i-1), 2i-1)       if L is even.
```

For the arbitrary arm `x_0,x_1,...,x_L`, with the hub `x_0` labeled zero, the
specialized formula is

```text
L odd:
  f(x_j) = j/2                     j = 0 mod 4
  f(x_j) = M-(j-1)/2               j = 1 mod 4
  f(x_j) = 7+(j+2)/2               j = 2 mod 4
  f(x_j) = M-7-(j+1)/2             j = 3 mod 4

L even:
  f(x_j) = j/2                     j = 0 mod 4
  f(x_j) = M-8-(j-1)/2             j = 1 mod 4
  f(x_j) = 7+(j+2)/2               j = 2 mod 4
  f(x_j) = M-1-(j-3)/2             j = 3 mod 4.
```

The campaign's sorted order already places the four short arms before the
arbitrary arm, so no nontrivial block permutation is needed. At `L=2` the
chosen "arbitrary" arm is indistinguishable from the other four, which causes
no problem.

Directly supported by the primary paper:

- the theorem for one arbitrary leg and all other legs of length at most two;
- the center-zero conclusion;
- the odd/even formulas above before the substitution `s=4`; and
- proof that the formulas are injective and realize all edge differences.

Inferred for the project:

- using the minimum-length-two restriction to identify the exact sorted shape
  `(2,2,2,2,L)`;
- substituting `s=4` and `M=L+8`;
- putting the formula values into hub-first contiguous-arm list order; and
- translating paper sets into the project's `ExactRange` predicates.

The first campaign's specialization is correct in both parity cases.

## Independent finite formula checks

I wrote a transient checker independently from the first campaign's reported
checker. Given a candidate list and its five block lengths, it required:

1. list length `M+1`, head zero, and label set exactly `{0,...,M}`;
2. traversal in hub-first, contiguous-arm, outward order;
3. exactly `M` induced differences; and
4. difference set exactly `{1,...,M}`.

Because the list and difference lengths equal the corresponding range sizes,
the two set equalities also rule out duplicates.

Using Python 3.14.4, the checker accepted:

- all 11,994 Bahls specializations with `m=2,...,2000` and `r=0,...,5`,
  after converting the paper's long-first blocks to project sorted order; and
- 5,008 Shan--Zhong specializations: every `L=2,...,5000`, plus
  `99991,99992,99993,99994,100000,100001,100002,100003,1000000`.

No candidate failed. The digest stream consisted, in the order reported
above, of ASCII records `A:{m}:{r}:{comma-separated-label-list}\n` followed by
`B:{L}:{comma-separated-label-list}\n`. Its SHA-256 was
`160f0c8dc676ba9bc4413dcb3fd2cd6c4fecae7acb0fed22a843407a66894297`.
This digest is self-reported telemetry, not an execution receipt and not a
proof. The checks can expose transcription or arm-order errors; they cannot
justify a quantified theorem.

## Coverage, noncoverage, and uncertainties

Inside the sorted minimum-two five-arm scope, Region A is `a4<=a0+1` and
Region B is `a0=a1=a2=a3=2`. Their intersection consists precisely of
`(2,2,2,2,2)` and `(2,2,2,2,3)`. Their uncovered complement can be written
exactly as

```text
a4 >= a0 + 2  and  a3 >= 3.
```

Thus these results leave profiles with spread at least two and at least two
arms longer than two. They do not prove the universal five-arm hub-zero
premise.

No counterexample was found to either formula or to either source-to-scope
translation. Remaining uncertainties are formal rather than empirical:

- arm permutation is mathematically immediate but is not yet a theorem about
  the project's numeric vertex convention;
- the papers reason with vertex functions and sets, while `ExactRange` uses
  lists, length, distinctness, and occurrence witnesses;
- natural-number subtraction and division in a literal Lean transcription
  require parity and lower-bound lemmas to avoid silent truncation; and
- the source papers are external mathematical arguments, not kernel-checked
  evidence in this repository.

An important non-generalization is explicit: Bahls--Lake--Wertheim's even-leg
part does not retain center zero. The hub-zero conclusion used here is valid
because the number of residual arms is five, not merely because Theorem 1
proves ordinary gracefulness for every number of legs.

## Precise promotion plan

Promotion should create two verified *subregion* theorems, not alter the open
universal premise directly.

1. **Pin the sources.** Retain the exact bibliographic statements, versioned
   URLs, fetched byte counts, and SHA-256 values above as source provenance.
   The formal theorem must remain meaningful even if the external pages later
   move.
2. **Freeze exact predicates.** Define, against `FiveArmSpider`,
   `NearUniform := l4 <= l0+1` and
   `FourTwos := l0=2 /\ l1=2 /\ l2=2 /\ l3=2`. Prove from sortedness that
   these are exactly the two literature intersections described above.
3. **Define total certificate constructors.** Implement a Bahls constructor
   parameterized by `m` and the number of long arms, including the explicit
   long-first-to-sorted block permutation. Implement a Shan--Zhong constructor
   parameterized by `L`, split by `L % 2` and depth `% 4`. Constructors should
   emit only `GracefulCertificate`; they should not carry authority flags.
4. **Prove formula well-formedness.** Establish arm-block lengths, total list
   length, hub head zero, quotient integrality in each residue class, and every
   subtraction lower bound. Prove the block permutation realizes precisely
   the numeric vertices generated by `FiveArmSpider.edges`.
5. **Prove exact vertex ranges.** Suggested lemmas are
   `bahlsLabels_exactRange` and `shanZhongLabels_exactRange`. A useful bridge
   lemma should convert a length-correct nodup list bounded by `[0,M]` into
   `ExactRange` without repeating low-level occurrence arguments.
6. **Prove exact difference ranges.** Suggested lemmas are
   `bahlsDifferences_exactRange` and
   `shanZhongDifferences_exactRange`. Mirror the papers' parity/residue
   partitions, but state the result directly about
   `FiveArmSpider.edgeDifferences` so the numeric-layout bridge is checked.
7. **Export only the two scoped results:**

   ```text
   nearUniform_isHubZeroGraceful
     (spider) (h : spider.l4 <= spider.l0 + 1) :
     exists certificate, IsHubZeroGraceful spider certificate

   fourTwos_isHubZeroGraceful
     (spider) (h0 : spider.l0 = 2) ... (h3 : spider.l3 = 2) :
     exists certificate, IsHubZeroGraceful spider certificate
   ```

8. **Audit before graph promotion.** Compile the new module, require
   `#print axioms` to report no axioms for the exported theorems, exercise
   independent ground instances in both parity branches and every
   near-uniform `r` case,
   and bind any evidence record to the exact source and Lean artifact digests.
9. **Route honestly.** Add evidence only to claims for these two subregions.
   They may reduce the search frontier to
   `a4>=a0+2 /\ a3>=3`, but they do not close, validate, or activate
   `FiveArmHubZeroPremise`, the Safe-Zone dependency, or the six-arm root.

## Honest conclusion

Both literature-derived positive regions are genuine and precisely compatible
with the campaign's stronger hub-zero requirement after the stated scope and
representation bridges. They are ready to become formalization nodes. Until
those bridges and formulas are proved in the kernel and pass the project's
validators, this report remains untrusted discovery material with no status
authority.
