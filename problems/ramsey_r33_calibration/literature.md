# Literature snapshot

Status checked: 2026-08-12.

The identity `R(3,3)=6` is classical and settled. This package uses it solely
as a framework calibration and makes no novelty, priority, or open-status
claim.

Primary historical references:

- F. P. Ramsey, “On a Problem of Formal Logic,” *Proceedings of the London
  Mathematical Society* s2-30 (1930), 264–286,
  <https://doi.org/10.1112/plms/s2-30.1.264>.
- R. E. Greenwood and A. M. Gleason, “Combinatorial Relations and Chromatic
  Graphs,” *Canadian Journal of Mathematics* 7 (1955), 1–7,
  <https://doi.org/10.4153/CJM-1955-001-4>.

The proof encoded in Lean is the familiar elementary argument: among the five
edges incident to one vertex, three share a color; either an edge among their
other endpoints has that color or all three such edges have the opposite
color. The K5 lower witness is a five-cycle and its complementary five-cycle.
