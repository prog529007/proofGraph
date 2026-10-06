# Wegner degree-four campaign sources and prior-work boundary

Status checked on 2026-10-04 UTC. This is a bounded literature search, not a
guarantee that every current or unpublished result has been located. Repeat
the status check before a later launch, supplying the same resulting disclosure
to both benchmark arms. If eleven colours has already been established for the
whole class, do not silently present the campaign as new discovery.

## Primary mathematical sources

1. Nicolas Bousquet, Quentin Deschamps, Lucas de Meyer and Theo Pierron,
   *Square Coloring Planar Graphs with Automatic Discharging*, SIAM Journal on
   Discrete Mathematics 38(1), 504-528 (2024),
   [DOI 10.1137/22M1492623](https://epubs.siam.org/doi/10.1137/22M1492623).
   Freely accessible author preprint:
   [arXiv:2204.05791v1](https://arxiv.org/abs/2204.05791v1),
   [HTML](https://arxiv.org/html/2204.05791v1).
   The proved bound is twelve. Its search alternates local reducibility work
   with an LP for discharging rules. The treatment of faces of length at least
   six has a separate mathematical justification; it is not finite sampling.
   Consult the paper for definitions and proof details rather than interpreting
   an LP output as the theorem. The preprint and published article should not
   be assumed byte-identical.

2. Xujun Liu, Zihui Xu and Xin Zhang,
   *Between proper and square colorings of planar graphs with maximum degree
   at most four*, [arXiv:2604.01126v1](https://arxiv.org/abs/2604.01126v1),
   [HTML](https://arxiv.org/html/2604.01126v1), submitted 2026-04-01.
   It explicitly describes twelve as the best square-colouring bound and proves
   mixed packing-colouring results. Those permit ordinary independent colour
   classes as well as distance-two independent classes; they are not an
   eleven-square-colour theorem.

3. Eun-Kyung Cho, Ilkyoo Choi and Bernard Lidicky,
   *Relaxation of Wegner's Planar Graph Conjecture for maximum degree 4*,
   [arXiv:2212.10643v1](https://arxiv.org/abs/2212.10643v1), later published with
   [DOI 10.1016/j.dam.2024.07.011](https://doi.org/10.1016/j.dam.2024.07.011).
   Its nine-colour result allows a repeated neighbourhood colour under
   specified conditions. This relaxation does not prove ordinary square
   nine-colourability.

The pre-launch search included the exact degree-four/eleven-colour target,
Wegner terminology, 2025-2026 papers and the published twelve-colour paper's
recent citation list. No primary-source proof of the unrestricted eleven-colour
target was found. This negative search finding is limited by indexing and
access, not evidence of exhaustive novelty certification. Restricted subclasses
and related colouring notions need their own prior-work checks.

## Author repository: optional research input

Public upstream:
[Lucas de Meyer, Square Coloring Stage](https://gitlab.com/lucas.de_meyer/square-coloring-stage).
The inspected revision is
`d88e4344f81d01e6ad5c4884b81d2898f21719bc`, committed 2023-02-06.
The public HTTPS Git endpoint was reachable and cloneable during preparation.
Immutable revision URLs and observed SHA-256 file identities are in
[source-lock.json](source-lock.json). Download again on the launch host if
wanted; do not depend on a mutable branch name.

No LICENSE file or SPDX declaration was present in the inspected tracked tree.
The public [GitLab project API](https://gitlab.com/api/v4/projects/30223158?license=true)
also reported no detected licence. This pack therefore does not redistribute
the upstream code, configuration tables or article full text, and does not
claim an open-source redistribution licence. Optional research access is
separate from permission to relicense or publish derivative code. The benchmark
works without that checkout. Attribute any imported argument or computation.

Direct inspection of the pinned files established the following operational
facts; these are not claims that the historical program has already been
reproduced on every new host:

- `solve_sys.py` calls CVXOPT's LP interface with GLPK. It also imports CVXPY,
  NumPy and SciPy. There is no Gurobi or other proprietary solver requirement
  in this revision.
- `proof_red.py` imports NumPy and Python igraph and initializes its colour
  budget to twelve. Its return value is a sufficient list-colourability test,
  not a complete decision procedure for every configuration.
- The repository has no dependency-version lock or installation recipe. A
  host must qualify the installed versions, including an actual GLPK call;
  importing CVXOPT alone does not establish that its GLPK backend works.
- `gen_files.py` performs potentially expensive enumeration. Its default
  output filenames have an extra `a` suffix compared with the saved lists read
  by `solve_sys.py`. Do not regenerate silently into a different filename and
  claim the LP consumed the new data.
- Saved neighbourhood-word lists have 20 degree-three-vertex rows, 1,540
  triangle rows and 324,008 pentagon rows. These are symbolic neighbourhoods,
  not a list of all planar graphs, and not a universal proof by themselves.

### Reading the symbolic configuration format

The uppercase symbols `T,S,P,H` denote incident faces of lengths three, four,
five and at least six. At face-boundary vertex positions, `3` marks degree
three; lowercase `t,s,p,h` mark a degree-four vertex and the face opposite the
central face. Triangle and pentagon words alternate vertex information with
edge-adjacent-face information. Degree-three-vertex words record three incident
face classes. Wildcards and cyclic matching occur in the historical excluded
patterns. Such words describe partial local constraints, not automatically
complete embedded graphs with all boundary identifications fixed.

The historical LP suppresses its twelve-colour reducible patterns. Changing
only the reducibility program's palette does not retroactively justify those
exclusions. Every exclusion used in an eleven-colour argument needs its own
correct hypotheses and extension proof. Further, the saved rules are rounded
decimal output and the LP uses numerical tolerances. Exact certificates must
be reconstructed and checked independently; a printed value near four is not
an exact discharging closure.

## Reproducibility and fairness

Both arms receive the same task, source lock and prior-work disclosures. Host
qualification may reproduce known tooling and tiny known-answer fixtures, but
must not pre-solve the eleven-colour research target or seed only one arm with
research findings. Preparation receipts and any optional upstream checkout
identity should be retained with the experiment. Do not include operator
credentials or private model state in those public receipts.
