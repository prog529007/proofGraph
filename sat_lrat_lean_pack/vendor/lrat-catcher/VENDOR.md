# Vendored LRAT-Catcher subset

This directory contains only `LRATCatcher/Basic.lean` and
`LRATCatcher/Kernel.lean`, copied byte-for-byte from the SSNC repository
[`akaashrp/ssnc`](https://github.com/akaashrp/ssnc.git) at commit
`771ac65c7f69a74d8383219e529b9eb2c9795b73`, paths
`vendor/lrat-catcher/LRATCatcher/{Basic,Kernel}.lean`, together with that
repository's vendored upstream MIT license.  Reproduction is possible with
`git show 771ac65:<path>` in an SSNC checkout; the hashes below are the durable
content identities and do not depend on that checkout.  SSNC introduced these
as Git blobs `1da2906...` (`Basic.lean`), `404b0b8...` (`Kernel.lean`), and
`8c2badb...` (`LICENSE`); they remain unchanged through inspected SSNC commit
`1413d33080de41de3435b2d45bfbdd3f770f7b9e`.

SSNC records these as a subset of
[`leansolving/lrat-catcher`](https://github.com/leansolving/lrat-catcher) at
upstream commit `4ec2168b810636e789da3349ab3e670af338187c`.  The upstream project
targeted Lean 4.30.  SSNC's `Kernel.lean` contains exactly two local Lean-4.32
compatibility `rfl` additions in `lratCheckerK_eq`: one after the add-RUP
`simp only [lratCheckerK, lratChecker, ih]`, and one after the add-RAT
`simp only [lratCheckerK, lratChecker, performRatAddK_eq, ih]`.  Therefore
this file is deliberately **not claimed to be byte-identical to upstream**.
SSNC declares `Basic.lean` and `LICENSE` unchanged from upstream.  There are no
local ProofGraph changes to the two copied SSNC source files; the two-import
`LRATCatcher.lean` package root was created by ProofGraph.

No LRAT text parser, reflection command, solver integration, showcase, or
executable is copied here.  `Basic.lean` does contain the lenient DIMACS parser
required by `Kernel.lean`'s imports and theorems, but the ProofGraph byte path
does not call it.  ProofGraph supplies its own exact-byte profile parser and
uses the vendored kernel checker only as the pinned mathematical soundness
layer.

SHA-256 locks:

- `LRATCatcher/Basic.lean`:
  `eba596f276ae5e54c6cf7ad0092dd30513127574c7dc5e4bc5d70ce376d144be`
- `LRATCatcher/Kernel.lean`:
  `e1dcf087aeb26ad1f149fda7b728fa9b8fcfd9f705b1c24669a2e030b3f7e4b7`
- `LRATCatcher.lean` (local two-import package root):
  `dd59f072a87450e2364cae28fbc9bfdd059fe48a390f290d14b564921a295c3f`
- `LICENSE`:
  `c27434d23df7241edd45a0b09690d730c866dc94e358c68cc91b85abae25bd0a`

The two Lean files include the local Lean 4.32 compatibility adjustments
documented in SSNC's `vendor/lrat-catcher/SSNC_VENDOR.md`.  This ProofGraph
slice validates them by a clean offline Lean 4.32.2 build, exact hash tests,
fixture checks, and an axiom audit.  Their exact hashes above are the authority
for this package; no broader upstream equivalence is asserted.
