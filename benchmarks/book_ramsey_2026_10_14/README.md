# Eight-hour Book Ramsey benchmark

One prospective systems comparison: eight adaptive ProofGraph researchers versus
one ordinary Codex conversation, both using **gpt-6.1-sol/xhigh**, with eight hours
per arm and the last 48 minutes reserved for reporting. The control uses native
`codex exec/resume`; it has no ProofGraph nodes, memory, packets, or synthesis
agents. See [protocol.json](protocol.json) for frozen conditions and scoring.

The target is a general construction witnessing
`R(B_(n-1), B_n) = 4n - 1`, not just a selected graph order. It comes from
[FrontierMath: Open Problems](https://epoch.ai/frontiermath/open-problems/ramsey-book-graphs),
not FrontierMath Tier 4. We have no private Epoch verifier. Eight hours is an
opportunity for research, not a promise to solve this longstanding problem.

This target combines inexpensive exact instance validation with substantial
theorem-building opportunities. It is also a useful test of the new exact-source
proof handoff: independent reductions must become coherent, reproducible proofs
with explicit gaps. Existing published families and computational examples are
given equally to both arms in [problem.txt](problem.txt); reproducing them is not
novel progress. The older `n <= 21` frontier is obsolete.

The existing Vultr VM supplies 20 vCPUs/80 GiB to adaptive research, eight
vCPUs/24 GiB to the control, and four vCPUs plus memory headroom to coordination.
Both arms have internet and the same basic mathematical tools. Separate OS
workspaces/grants and access restrictions prevent local result exchange.
Independent sign-ins may still share usage quota. This is not an equal-token
or equal-CPU comparison, and one pair cannot establish statistical superiority.

The deployed source snapshot includes the uncommitted proof-package/convergence
implementation on local main. A deployment manifest hashes its actual bytes;
the Git base alone does not identify the experimental condition. Original Leech
sources and results are retained unchanged. Source and prompts must not be edited
under the new scored run. A separate known-answer live qualification exercises
the deadline path without doing work on the benchmark problem.

## Finite witness checks

```sh
python3 benchmarks/book_ramsey_2026_10_14/check_submission.py witness.json
PYTHONPATH=src python3 -B -m unittest tests.test_book_ramsey_benchmark
```

`witness.json` has exactly `n` and `adjacency`. Bits are column-major upper
triangle entries. The checker counts common neighbors on each red edge and
common nonneighbors on each blue edge; it does not assume regularity or a
circulant construction. Its validation is cross-checked against direct book
subgraph enumeration on every six-vertex graph and randomized larger graphs.
The local implementation bounds inputs to `n <= 1000` and 16 MiB for predictable
checking costs; this does not restrict the mathematical research target.

Do not import or execute untrusted `solution.py` files during data inspection.
Algorithm timing/reproduction requires a separately isolated, bounded process.
Finite validation does not establish novelty, an infinite family, or the full
conjecture. Score independent mathematical validity, scope, novelty, usable proof
packages and reproducibility—not just node counts. No superiority claim is
presupposed by the protocol.
