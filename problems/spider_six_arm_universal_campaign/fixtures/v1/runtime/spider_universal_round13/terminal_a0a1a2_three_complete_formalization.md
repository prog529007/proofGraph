# Round-13 authority-inert formalization of the `(3,3,3,d,n)` face

Date: 2026-08-15 UTC

## Authority boundary and exact outcome

This is an isolated Lean formalization report. It is not a ProofGraph evidence
or validation receipt, an activation, a claim-status change, a typed-frontier
update, or a campaign-status update. No ProofGraph record or attempt was
created. No umbrella module, shared test, shared documentation, root theorem,
or authority-bearing file was edited.

```text
authority=false
claim_status=null
proofgraph_records=0
proofgraph_attempts=0
```

The paper source was frozen at 19,493 bytes and SHA-256
`919af479b07d5154c6daa8350dfbdd0c293b1863caf240e4c49a4e5159ed04ec`:

```text
runtime/spider_universal_round13/terminal_a0a1a2_three_complete.md
```

The formal result has one important, explicit boundary. Lean now proves the
whole sorted face

```text
(3,3,3,d,n),  3 <= d <= n
```

conditional on the existing ordinary proposition
`InteriorEndpointGracefulPathFamily`. The new module does not assert or close
that proposition. Therefore it is not an unconditional Lean proof of the full
`c=3` face. The complete `d=3,4,5,6` surface is unconditional, as are all 71
finite rows, all ten seam-five cores and their recurrence, the witness-level
large bridge, and each large-branch threshold-equality row.

## Exact finite and bottom-ray coverage

`TerminalA0A1A2ThreeFiniteKey` contains exactly these 71 pairs:

```text
d=3:  n=3..16     (14)
d=4:  n=4..16     (13)
d=5:  n=5..14     (10)
d=6:  n=6..14      (9)
d=7:  n=7..11      (5)
d=8:  n=8..11      (4)
d=9:  n=9..12      (4)
d=10: n=10..12     (3)
d=11: n=11..13     (3)
d=12: n=12..13     (2)
d=13: n=13..14     (2)
d=14: n=14          (1)
d=15: n=15          (1)
```

Every displayed certificate from the paper report is retained literally in
`terminalA0A1A2ThreeFiniteCertificate`. Seventy-one separate kernel checks
avoid hiding the data behind a solver result. The public theorem
`terminalA0A1A2Three_finite_hubZero` dispatches over exactly the key above and
returns the corresponding hub-zero certificate.

The four infinite bottom rays use the exact reviewed cracks:

```text
d=3: prefix length 10, q=n-10, reflected endpoint 6, n>=17
d=4: prefix length  9, q=n-9,  endpoint 7,           n>=17
d=5: prefix length  8, q=n-8,  reflected endpoint 6, n>=15
d=6: prefix length  7, q=n-7,  endpoint 7,           n>=15
```

The endpoint-six family is closed constructively in the new module from 14
checked bases of orders 7 through 20 and the existing 13-step endpoint
recurrence. The endpoint-seven tails use the already closed project theorem.
The four exported ray theorems retain hub-zero graceful conclusions; they do
not claim `TopFivePathCover`. Together with the finite rows they yield the
unconditional theorem `terminalA0A1A2Three_d3_to_d6_hubZero`.

## Ten seam-five cores and local bridge

`TerminalThreeAlphaCore d cut` packages four blocks of lengths `(3,3,3,d)`,
their exact label and hub-path-difference permutations of `1..d+9`, alpha
crossing at `cut`, the cut bounds, and the parity-selected terminal leaf.
The ten literal paper cores for `d=7,...,16` are kernel checked at

```text
cut = 3 + floor(d/2).
```

`terminalThreeAlphaCore_step` inserts the appropriate low- or high-oriented
ten-label zipper and proves the exact recurrence

```text
(d,cut) -> (d+10,cut+5).
```

`terminalThreeAlphaCore_allData` reduces an arbitrary `d>=7` modulo 10,
selects one of the ten bases, and iterates that recurrence. Audit probes include
`d=7,15,16,17,25,26`, and `10007`.

The local bridge has the exact reusable surface

```text
TerminalThreeAlphaCore d cut
IsInteriorEndpointGracefulPermutation q (d+9-cut) values
---------------------------------------------------------
IsHubZeroGraceful (3,3,3,d,q+1) certificate.
```

It transports every core label above `cut` by `q`, translates the endpoint
path into the resulting gap, and adds the new maximum label to the fifth arm.
The core differences become `q+1,...,q+d+9`; the fifth arm contributes the
maximum difference, seam `q`, and tail differences `1,...,q-1`. This proves the
numeric hub-zero certificate directly through `fiveBlockCertificate_hubZero`.

For `cut=3+floor(d/2)` and `q=n-1`, the demanded endpoint is exactly

```text
terminalThreeAlphaEndpoint d
  = d+6-floor(d/2)
  = ceil(d/2)+6.
```

Thus `terminalA0A1A2Three_dGe7_of_endpointWitness` exposes the smallest honest
future discharge point: one local endpoint witness, not a global worker or
research contract.

## Conditional aggregate boundary

The large threshold is

```text
terminalThreeAlphaThreshold d = ceil(d/2)+8.
```

For sorted `d>=7` rows strictly below it, arithmetic proves membership in the
71-row finite key. At equality, the demanded endpoint is the maximum endpoint
`q-1`; a reflected Walecki path constructs that case without the family
premise. Strictly above the threshold, the endpoint is strictly interior and
is obtained from the supplied `InteriorEndpointGracefulPathFamily`.

The final exported theorem is therefore exactly

```text
terminalA0A1A2Three_hubZero_of_interiorEndpointFamily
  (family : InteriorEndpointGracefulPathFamily)
  (d n : Nat) (lower : 3 <= d) (ordered : d <= n) :
  exists certificate,
    IsHubZeroGraceful (terminalA0A1A2ThreeSpider d n lower ordered)
      certificate
```

No theorem in the module removes `family`, closes the whole `a0=a1=3`
stratum, proves `FiveArmHubZeroPremise`, or derives a six-arm theorem.

## Hostile audit and builds

The isolated audit checks:

- a 71-element enumeration, all 13 symbolic finite ranges, and both outside
  boundaries of every range;
- endpoint-six orders 7 and 8 and endpoint-seven orders 8 and 9;
- the first large certificate on each of the four fixed-crack rays;
- all ten core bases and recurrence transitions `7->17`, `15->25`, and
  `16->26`;
- the `d=7,15,16` threshold equalities through unconditional maximum-endpoint
  tails, plus conditional probes at `(17,17)` and `(1000,1000)`;
- rejection of a duplicated-label mutation and of a label-preserving mutation
  that removes difference 6; and
- the axiom surface of every promoted constructor and theorem.

Both files passed fresh direct compilation with warnings promoted to errors:

```text
lake env lean -DwarningAsError=true \
  lean/ProofGraphSpiderUniversal/TerminalA0A1A2ThreeComplete.lean

lake env lean -DwarningAsError=true \
  lean/ProofGraphSpiderUniversal/TerminalA0A1A2ThreeCompleteAudit.lean
```

The main check exited 0 in 14.25 seconds with no output. The audit check exited
0 in 1.48 seconds. Its `#print axioms` output contains only the standard Lean
dependencies `propext`, `Classical.choice`, and `Quot.sound`; the finite table
theorem itself reports only `propext` and `Quot.sound`. A source scan found no
`native_decide`, `sorry`, `admit`, declared `axiom`, or `unsafe` definition.
`git diff --check` passed for both Lean files.

## Frozen Lean outputs

| Path | Bytes | SHA-256 |
|---|---:|---|
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TerminalA0A1A2ThreeComplete.lean` | 119,959 | `3d4fba7be379af6f28bc1cf8d3c8b88112a79427ca3c86864b1f530ebe8c3377` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TerminalA0A1A2ThreeCompleteAudit.lean` | 14,407 | `aa696f87c2f9f59aa798148f2e171be3d08cd5f43b9349b26b996f3a78035d69` |

These files are additive and isolated. They are not imported by a shared
umbrella and carry no ProofGraph authority.
