# Round 35: shifted start-four residual completion

Date: 2026-08-15 UTC

## 1. Exact outcome and authority boundary

This checkpoint adds exactly three isolated constructive Lean modules and
their three direct audits.  The shifted-family results are

~~~text
Nonempty (ShiftedThreeArmBlock 4 5 e 3)    for every e >= 5,
Nonempty (ShiftedThreeArmBlock 4 4 e 3)    for every e >= 4,
Nonempty (ShiftedThreeArmBlock 2 6 e 3)    for every e >= 6.
~~~

Two start-four carriers and the required carrier/shifted-arm orderings give
five hub-zero five-arm rays:

~~~text
S(2,4,4,5,e)    for every e >= 5,
S(3,4,4,5,e)    for every e >= 5,
S(2,4,4,4,e)    for every e >= 4,
S(3,4,4,4,e)    for every e >= 4,
S(2,2,4,6,e)    for every e >= 6.
~~~

The three requested residual rays are the first, third, and fifth lines.
The two lines beginning with three are carrier amplifications requiring no
additional shifted table or endpoint family.

The family and final-ray theorem surface is exactly

~~~text
shiftedFourFive_startFour_all
twoFourFourFive_hubZero_all
threeFourFourFive_hubZero_all
shiftedFourFour_startFour_all
twoFourFourFour_hubZero_all
threeFourFourFour_hubZero_all
shiftedTwoSix_startFour_all
twoTwoFourSix_hubZero_all
~~~

This report and every transient replay file are authority-inert.  They create
no ProofGraph record and do not change retained campaign, root, status,
closure, or durable-frontier state.

## 2. Carriers and the alternating-order bridge

The two literal start-four carriers are

~~~text
twoFourAlphaCore : RootZeroAlphaTwoArmCarrier 2 4 4
  [5,1] | [6,3,4,2]

threeFourAlphaCore : RootZeroAlphaTwoArmCarrier 3 4 4
  [7,1,6] | [4,3,5,2].
~~~

Lean checks their exact arm lengths, labels with hub zero, differences,
depth-parity intervals, and crossing at cut three.  The (4,5,e) and (4,4,e)
blocks use the frozen standard carrier-first bridge.  This produces the
sorted orders

~~~text
[2,4,4,5,e], [3,4,4,5,e],
[2,4,4,4,e], [3,4,4,4,e].
~~~

The (2,6,e) block requires the new ordering

~~~text
carrier arm0 | shifted arm0 | carrier arm1 |
shifted arm1 | shifted long arm.
~~~

Lean packages it as

~~~text
alphaGapAlternatingFiveArmSpider a n0 b n1 n2
alphaGapAlternatingCertificate
rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm_alternating
~~~

under the exact sortedness hypotheses

~~~text
2 <= a <= n0 <= b <= n1 <= n2.
~~~

The certificate blocks are exactly lift(core.arm0), block.arm0,
lift(core.arm1), block.arm1, block.arm2.  Its proof reuses the existing
alpha-gap label insertion and shifted-difference lemmas, proving only the
list permutations needed for this arm order.  Instantiation
(a,n0,b,n1,n2,s)=(2,2,4,6,e,4) gives S(2,2,4,6,e).

## 3. Exact finite tables

The following are the canonical source rows.  Each line is e: followed by
the three comma-separated arms, with bare vertical bars between arms and LF
after the row.

### (4,5,e), exactly e=5,...,24

~~~text
5:12,16,6,7|13,5,10,8,17|14,11,4,15,9
6:15,10,6,17|14,5,11,8,18|13,12,4,16,9,7
7:16,10,7,11|14,19,8,6,18|15,5,12,13,4,17,9
8:17,19,6,12|15,10,11,8,20|16,5,13,9,18,4,14,7
9:16,21,8,10|18,12,13,6,20|17,5,14,11,7,15,4,19,9
10:19,21,6,14|17,10,13,8,22|18,5,15,9,20,4,16,7,11,12
11:20,22,6,15|19,5,16,11,12|18,10,13,9,21,4,17,7,14,8,23
12:19,10,8,24|21,13,16,6,23|20,5,17,12,11,15,9,22,4,18,7,14
13:21,5,18,12|22,14,17,6,24|20,10,11,16,7,19,4,23,9,13,15,8,25
14:22,5,19,13|23,14,16,8,26|21,10,9,24,4,20,7,17,12,15,11,18,6,25
15:22,10,15,13|24,14,17,8,27|23,5,20,16,9,25,4,21,7,18,12,11,19,6,26
16:23,10,13,15|25,14,18,8,28|24,5,21,27,6,20,11,16,17,9,26,4,22,7,19,12
17:25,5,22,13|24,10,16,12,15|26,14,19,8,29,28,6,21,11,18,20,7,23,4,27,9,17
18:25,10,18,13|27,14,20,8,30|26,5,23,16,17,19,9,28,4,24,7,21,12,15,11,22,6,29
19:26,10,18,15|27,5,24,13,17|28,14,12,19,9,29,4,25,7,22,16,21,8,31,30,6,23,11,20
20:27,10,20,16|28,5,25,17,15|29,14,19,13,22,8,32,31,6,24,11,18,21,9,30,4,26,7,23,12
21:29,5,26,15|28,10,20,13,17|30,14,16,22,9,31,4,27,7,24,12,21,18,23,8,33,32,6,25,11,19
22:29,10,22,15|30,5,27,18,16|31,14,19,13,24,8,34,33,6,26,11,21,17,20,12,25,7,28,4,32,9,23
23:31,5,28,17|30,10,23,18,16|32,14,20,11,27,6,34,35,8,25,13,21,24,9,33,4,29,7,26,12,22,15,19
24:32,5,29,18|31,10,24,15,17|33,14,21,13,26,8,36,35,6,28,11,23,19,16,22,12,27,7,30,4,34,9,25,20
~~~

SHA-256:
a31e1c55de8fa4782902dde80b3f4938270bd4630f806308607df7d4ed871838.

### (4,4,e), exactly e=4,...,29

~~~text
4:10,5,6,14|11,13,4,7|12,8,15,9
5:12,5,9,7|13,10,4,14|11,6,15,16,8
6:12,7,6,16|14,17,8,10|13,5,9,15,4,11
7:14,5,11,7|15,10,8,18|13,12,4,16,9,6,17
8:14,19,8,11|16,10,6,18|15,5,12,13,4,17,9,7
9:16,5,13,10|17,12,6,19|15,11,9,18,4,14,7,8,20
10:17,5,14,12|18,13,6,20|16,10,9,19,4,15,7,11,8,21
11:17,10,11,13|19,22,8,12|18,5,15,21,6,14,9,20,4,16,7
12:18,10,12,11|20,15,6,22|19,5,16,13,9,21,4,17,7,14,8,23
13:19,10,15,12|20,5,17,11|21,13,9,22,4,18,7,14,16,6,23,24,8
14:20,10,15,12|22,14,8,25|21,5,18,11,13,9,23,4,19,7,16,17,6,24
15:21,10,13,15|22,5,19,12|23,14,18,6,25,26,8,16,11,17,7,20,4,24,9
16:22,10,16,12|23,5,20,13|24,14,9,25,4,21,7,18,15,17,8,27,26,6,19,11
17:23,10,13,15|24,5,21,16|25,14,18,8,28,27,6,20,11,17,9,26,4,22,7,19,12
18:24,10,16,12|25,5,22,13|26,14,19,8,29,28,6,21,11,18,15,17,9,27,4,23,7,20
19:25,10,18,16|26,5,23,17|27,14,19,9,28,4,24,7,21,12,15,11,22,6,29,30,8,20,13
20:26,10,18,15|27,5,24,13|28,14,16,22,7,25,4,29,9,19,12,17,21,8,31,30,6,23,11,20
21:27,10,20,16|28,5,25,18|29,14,17,12,23,7,26,4,30,9,21,15,13,22,8,32,31,6,24,11,19
22:28,10,20,13|29,5,26,15|30,14,17,21,12,24,7,27,4,31,9,22,16,18,23,8,33,32,6,25,11,19
23:29,10,22,15|30,5,27,18|31,14,17,19,13,24,8,34,33,6,26,11,21,16,20,12,25,7,28,4,32,9,23
24:30,10,23,19|31,5,28,17|32,14,20,11,27,6,34,35,8,25,13,21,16,18,15,22,12,26,7,29,4,33,9,24
25:31,10,24,15|32,5,29,18|33,14,20,25,9,34,4,30,7,27,12,22,19,17,21,13,26,8,36,35,6,28,11,23,16
26:33,5,30,18|34,14,21,19|32,10,25,15,20,17,23,12,28,7,31,4,35,9,26,22,13,27,8,37,36,6,29,11,24,16
27:34,5,31,18|35,14,22,19|33,10,26,15,20,16,25,11,30,6,37,38,8,28,13,23,21,27,9,36,4,32,7,29,12,24,17
28:35,5,32,18|36,14,23,20|34,10,27,15,22,16,26,11,31,6,38,39,8,29,13,24,19,21,17,25,12,30,7,33,4,37,9,28
29:36,5,33,18|37,14,24,20|35,10,28,15,23,21,16,27,11,32,6,39,40,8,30,13,25,19,22,29,9,38,4,34,7,31,12,26,17
~~~

SHA-256:
d16e8834554023c4e5e5e3cb84f2f46e94bb3996c2ef648f0599d6a3281b206b.

### (2,6,e), exactly e=6,...,29

~~~text
6:14,10|12,7,9,15,4,11|13,5,8,17,16,6
7:13,7|15,11,8,18,17,6|14,5,10,12,4,16,9
8:14,11|16,10,6,18,19,8|15,5,12,7,9,17,4,13
9:17,11|15,20,8,10,6,19|16,5,13,12,9,18,4,14,7
10:16,10|18,21,8,13,6,20|17,5,14,12,11,7,15,4,19,9
11:19,13|18,5,15,11,8,22|17,10,9,20,4,16,7,12,14,6,21
12:18,10|19,5,16,22,6,15|20,23,8,13,9,21,4,17,7,14,12,11
13:19,10|20,5,17,12,8,24|21,13,11,14,7,18,4,22,9,15,16,6,23
14:22,14|21,5,18,15,8,25|20,10,12,13,9,23,4,19,7,16,11,17,6,24
15:23,14|21,10,15,16,8,26|22,5,19,25,6,18,11,13,17,7,20,4,24,9,12
16:24,14|22,10,12,17,8,27|23,5,20,26,6,19,11,18,7,21,4,25,9,13,16,15
17:25,14|23,10,11,20,6,27|24,5,21,15,17,9,26,4,22,7,19,12,16,13,18,8,28
18:26,14|25,5,22,13,15,18|24,10,16,20,7,23,4,27,9,17,12,19,8,29,28,6,21,11
19:27,14|26,5,23,15,13,18|25,10,17,11,22,6,29,30,8,20,16,19,9,28,4,24,7,21,12
20:28,14|27,5,24,13,17,12|26,10,18,16,19,9,29,4,25,7,22,15,21,8,31,30,6,23,11,20
21:29,14|27,10,20,16,15,17|28,5,25,31,6,24,11,19,12,23,7,26,4,30,9,21,18,13,22,8,32
22:30,14|28,10,20,13,16,18|29,5,26,15,19,11,25,6,32,33,8,23,17,22,9,31,4,27,7,24,12,21
23:31,14|30,5,27,18,16,19|29,10,22,15,20,12,25,7,28,4,32,9,23,17,13,24,8,34,33,6,26,11,21
24:32,14|30,10,23,16,19,15|31,5,28,17,22,12,26,7,29,4,33,9,24,18,20,11,27,6,34,35,8,25,13,21
25:33,14|31,10,24,15,20,17|32,5,29,18,22,12,27,7,30,4,34,9,25,19,21,13,26,8,36,35,6,28,11,23,16
26:34,14|32,10,25,15,21,17|33,5,30,18,23,12,28,7,31,4,35,9,26,19,16,24,11,29,6,36,37,8,27,13,22,20
27:35,14|34,5,31,18,21,17|33,10,26,15,23,13,28,8,38,37,6,30,11,25,16,22,20,27,9,36,4,32,7,29,12,24,19
28:36,14|34,10,27,15,23,21|35,5,32,18,22,16,26,11,31,6,38,39,8,29,13,24,17,20,25,12,30,7,33,4,37,9,28,19
29:37,14|35,10,28,15,24,21|36,5,33,18,20,26,12,31,7,34,4,38,9,29,19,23,16,27,11,32,6,39,40,8,30,13,25,17,22
~~~

SHA-256:
6954cb03a261ffded4ef183516338fc5d5cf3ecf926a23407a86d40f63cdae99.

For all seventy rows, Lean kernel-checks the three lengths, labels beginning
at four, and differences beginning at one.  An independent parser compared
all three private Lean tables to these canonical bytes and found exact
20/26/24-row equality.

## 4. The three high-leaf tails

### (4,5,e)

The independent alpha base at e=13 is

~~~text
[19,7,18,4]
[21,6,23,5,25]
[22,9,15,13,14,11,16,12,20,10,17,8,24].
~~~

It has cut thirteen, high leaf twenty-four, and seam eleven.  For e>=25 put
m=e-13, so m>=12.  The closed endpoint-ten family gives a graceful
permutation of length m beginning at ten.  Raising old labels above thirteen
by m and translating fresh labels by fourteen places the fresh head at
twenty-four; the raised leaf is 24+m, so the joining difference is m.  The
finite table ends at e=24 and the exact first tail e=25 is

~~~text
[31,7,30,4]
[33,6,35,5,37]
[34,9,27,13,26,11,28,12,32,10,29,8,36,
 24,14,25,16,23,15,21,17,22,19,20,18].
~~~

### (4,4,e) and (2,6,e)

Both remaining tails use cut fifteen, high leaf twenty-eight, seam thirteen,
base length seventeen, and the closed endpoint-twelve family.  For e>=30,
m=e-17>=13.  Translating the endpoint-twelve path by sixteen puts its head at
twenty-eight, while raising the old high leaf gives 28+m.

The two alpha bases are

~~~text
(4,4,17):
[21,9,27,4]
[24,8,22,5]
[25,10,23,13,16,15,17,12,19,11,20,14,18,7,26,6,28]

(2,6,17):
[22,5]
[24,8,26,6,27,4]
[25,10,17,13,21,11,20,7,19,14,16,15,18,12,23,9,28].
~~~

The exact first-tail blocks at e=30 are

~~~text
(4,4,30):
[34,9,40,4]
[37,8,35,5]
[38,10,36,13,29,15,30,12,32,11,33,14,31,7,39,6,41,
 28,16,27,17,26,18,25,19,24,20,23,21,22]

(2,6,30):
[35,5]
[37,8,39,6,40,4]
[38,10,30,13,34,11,33,7,32,14,29,15,31,12,36,9,41,
 28,16,27,17,26,18,25,19,24,20,23,21,22].
~~~

In each tail, fresh internal differences 1,...,m-1, the joining difference m,
and raised alpha differences m+1 onward partition the required difference
interval; the low, fresh, and raised-high labels partition the required label
interval.

## 5. Independent semantic and mutation replay

The deterministic checker verifies the three canonical digests, all seventy
finite rows, all three alpha bases, both carriers, endpoint-ten and
endpoint-twelve boundary and large constructions, tail values through
e=1000, and all five final rays.  It rejects duplicate-label, adjacent-swap,
truncation, missing-key, leaf/cut/seam, endpoint, carrier, and arm-order
mutations.  Its exact output is

~~~text
PASS: exact row digests and 70 finite shifted blocks
PASS: three alpha bases/cuts/leaves/seams and two carriers
PASS: endpoint-10/12 boundaries and large tails through e=1000
PASS: five standard/alternating composite rays
PASS: duplicate/swap/truncate/missing-key/alpha/endpoint/carrier/order mutations
~~~

Exact transient bindings are:

| Path | Bytes | SHA-256 |
|---|---:|---|
| /tmp/round35_shifted_45_rows.txt | 1,345 | a31e1c55de8fa4782902dde80b3f4938270bd4630f806308607df7d4ed871838 |
| /tmp/round35_shifted_44_rows.txt | 1,827 | d16e8834554023c4e5e5e3cb84f2f46e94bb3996c2ef648f0599d6a3281b206b |
| /tmp/round35_shifted_26_rows.txt | 1,760 | 6954cb03a261ffded4ef183516338fc5d5cf3ecf926a23407a86d40f63cdae99 |
| /tmp/proofgraph_round35_start4_audit.py | 12,913 | 340fa293abf06225a47cd1a92292aa8279a932614ca435d9b54a42b45b956805 |
| /tmp/proofgraph_round35_frontier_delta.py | 3,073 | 87aadf02ad96f5f6c6ab9dac6c680f22a28481b8be3b6a8d4c4dacf33693919f |
| /tmp/proofgraph_round34_frontier_delta.py | 3,126 | c8b5775591d2421f8c6c2f401851703525cc28666314ce847ef2f6219bf119a7 |
| /tmp/proofgraph_round33_frontier_delta.py | 3,042 | 841010a3c977403dcf3c9457609bafacbf394e406ba4e384d9f3e7d5e323c8ac |
| /tmp/frontier_classifier.py | 11,113 | d44ccb40c6814e22edf668502249d65aa2314ff794c070c2e313cf3f1ce5e82c |

These files are independent replay inputs, not repository dependencies or
authority sources.

## 6. Bounded classifier telemetry

The delta replay begins at the exact post-round-34 union.  Each ray column
shows direct/marginal counts in this order:

~~~text
(2,2,4,6,e), (2,4,4,4,e), (2,4,4,5,e),
(3,4,4,4,e), (3,4,4,5,e).
~~~

| Universe | Semantics | Prior r34 | 2246 | 2444 | 2445 | 3444 | 3445 | After r35 |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| maximum arm at most 16 | Lean | 399 | 11/11 | 13/13 | 12/12 | 13/13 | 12/12 | 460 |
| maximum arm at most 16 | paper | 3,177 | 11/11 | 13/11 | 12/12 | 13/11 | 12/12 | 3,234 |
| total at most 40 | Lean | 702 | 21/21 | 23/23 | 21/21 | 22/22 | 20/20 | 809 |
| total at most 40 | paper | 1,659 | 21/21 | 23/21 | 21/21 | 22/20 | 20/20 | 1,762 |
| total at most 60 | Lean | 1,388 | 41/41 | 43/43 | 41/41 | 42/42 | 40/40 | 1,595 |
| total at most 60 | paper | 10,210 | 41/41 | 43/41 | 41/41 | 42/40 | 40/40 | 10,413 |

All five rays are wholly marginal against the prior Lean union.  On the paper
side, the only prior overlaps are

~~~text
(2,4,4,4,4), (2,4,4,4,5),
(3,4,4,4,4), (3,4,4,4,5).
~~~

After all five rays, the next five paper residuals in total/lexicographic
order are

~~~text
(2,3,4,6,6)
(2,3,5,5,6)
(2,2,4,7,7)
(2,2,5,6,7)
(2,3,3,7,7).
~~~

The first two have total twenty-one.  These counts are routing telemetry, not
an exhaustion theorem or a durable-frontier mutation.

Exact replay output:

~~~text
max16 lean (399, 11, 11, 13, 13, 12, 12, 13, 13, 12, 12, 460) paper (3177, 11, 11, 13, 11, 12, 12, 13, 11, 12, 12, 3234)
total40 lean (702, 21, 21, 23, 23, 21, 21, 22, 22, 20, 20, 809) paper (1659, 21, 21, 23, 21, 21, 21, 22, 20, 20, 20, 1762)
total60 lean (1388, 41, 41, 43, 43, 41, 41, 42, 42, 40, 40, 1595) paper (10210, 41, 41, 43, 41, 41, 41, 42, 40, 40, 40, 10413)
PASS: exact post-round34 marginals and next five paper residuals
~~~

## 7. Lean audits, builds, and source bindings

The three audits check carrier literals and parity, all finite boundaries,
the exact first tail blocks, requested theorem signatures and arm ordering,
lower/tail/e=1000 full certificates, independent mutations, and material
axiom surfaces.  Lean reports only the project's expected foundations
propext, Classical.choice, and Quot.sound where applicable.

All six files passed direct warning-as-error Lean compilation.  The retained
workspace passed a six-target warning-as-error build ending with

~~~text
Build completed successfully (33 jobs).
~~~

A fresh source-only copy of spider_pack and spider_universal_lean_pack,
excluding inherited .lake directories, rebuilt the same six targets under
warning-as-error and also ended with

~~~text
Build completed successfully (33 jobs).
~~~

The clean workspace was /tmp/proofgraph-round35-clean.nHVr9O.  No build
process remained when the result was bound, and all six copied source hashes
match the retained workspace.

Frozen reused sources are:

| Repository path | Bytes | SHA-256 |
|---|---:|---|
| spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeThreeCompletion.lean | 16,748 | 61ddd91581f04c69b1a6a6e1c47edf6f1e78858fc8fedd63c384e11e52f5bb0a |
| spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeEqualAmalgamation.lean | 38,589 | 93c8aeb2429e8f63438f4d929af036711f71d034043f1b4e890930a2a52666c5 |
| spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointTenFamily.lean | 47,721 | f3c9d3f8c2d028926897e1403f6020646346dade10dcf441b5009f57599133ab |
| spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointTwelveFamily.lean | 51,705 | 2b92dd6e27b6ae93e4fb23fabcd1b6b10e11e413c76bb20098d0141f49859119 |

Exact new-source bindings are:

| Repository path | Bytes | SHA-256 |
|---|---:|---|
| spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedFourFiveStartFourCompletion.lean | 10,380 | 1a307ce37c0fd210bd65f38ad7e585292058e5cbb8b4a863d1f0a89758d1c6f5 |
| spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedFourFiveStartFourCompletionAudit.lean | 6,249 | feea55dc417df8a7a13404459f1a0642fc3537d04af97e75015e621ae2a66a60 |
| spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedFourFourStartFourCompletion.lean | 9,861 | df70f43a75b560429577b709d664b40c8a138753634efb0a21d1eb2e63d3d373 |
| spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedFourFourStartFourCompletionAudit.lean | 5,595 | e60cc18bf222b4d4deebf4963dc03ce504ef40952740fde38947f05351266ae8 |
| spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedTwoSixAlternatingCompletion.lean | 18,052 | e089e9b762d6a6f472a6c47c709cb172e3727c1fda01a60f4be2ee8178ad5419 |
| spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedTwoSixAlternatingCompletionAudit.lean | 5,442 | 7435585f5860507963f21be7f1a887c5c98b9496dbd06b041668be0679723117 |

The modules are isolated and additive.  They are imported only along their
local dependency chain and by their direct audits, not by a shared umbrella,
documentation index, test suite, campaign runner, or authority layer.

## 8. Framework observations

This checkpoint exposed three reusable engineering lessons.

- Shifted finite witnesses and the alpha base at the same e need not be the
  same labeling.  Treating the alpha row as a distinguished finite-table row
  is an invalid checker assumption.
- The mathematical alpha-gap splice is invariant under permuting whole arms,
  but the sorted FiveArmSpider constructor forces a separate bridge for each
  relative carrier/shifted-arm order.  A future permutation-indexed bridge
  could replace the standard, interleaved, and alternating proof variants.
- Tail construction has two lower bounds: the seam only requires
  seam<=extension, while an endpoint family can impose a stronger domain
  bound.  Naming both facts separately avoids misleading type errors.

The hash-first canonical-row workflow was effective: it detected
transcription issues before Lean source freeze, while the source parser then
proved exact byte-to-table correspondence.

## 9. Explicit nonclaims

This checkpoint does not claim or formalize:

- minimality or uniqueness of a finite table, alpha base, carrier, cut, seam,
  tail, or arm ordering;
- nonexistence of other carriers, alpha bases, or endpoint constructions;
- a new endpoint-ten or endpoint-twelve theorem;
- a classification of every possible carrier/shifted arm permutation;
- shifted blocks at a start other than four;
- a shifted theorem for arbitrary three-arm profiles;
- hub-zero gracefulness of every five-arm or six-arm spider;
- exhaustion of the paper or Lean bounded universes; or
- any ProofGraph root, campaign, attempt, status, closure, authority, or
  frontier mutation.

It proves exactly the three shifted families, the alternating bridge, and the
five hub-zero rays stated in Section 1.
