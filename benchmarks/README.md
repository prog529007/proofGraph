# ProofGraph benchmarks

Use the [benchmark guide](../docs/BENCHMARKS.md) to launch a new comparison.
Record its source revision and use the same problem and supplied background for
all methods. The material below records specific experiments and prepared
conditions. Where a launch, completion, or review record exists, read it alongside
the protocol to see what actually ran and what the results establish.

| Problem or suite | Inputs and protocol |
| --- | --- |
| Antimagic trees | [Problem, control arms, and checker](antimagic_trees_2026_10_25/README.md) |
| Manickam–Miklós–Singhi | [Brief](mms_2026_10_23/problem.txt), [protocol](mms_2026_10_23/protocol.json), [launch record](mms_2026_10_23/launch.json) |
| Large Steiner systems | [Pilot and revised worker allocations](steiner_systems_2026_10_21/README.md), [single-session control](steiner_systems_2026_10_21/single_control.md) |
| Erdős–Gyárfás | [Run history, continuations, and witness checker](erdos_gyarfas_2026_10_15/README.md) |
| Book Ramsey | [Construction search and witness checker](book_ramsey_2026_10_14/README.md) |
| Leech trees | [Brief](leech_trees_2026_10_14/problem.txt), [protocol](leech_trees_2026_10_14/protocol.json), [witness checker](leech_trees_2026_10_14/check_submission.py) |
| Closed proof reconstruction | [Common background, list-coloring problems, and controls](proof_reconstruction_2026_10_25/README.md) |
| Fan–Raspaud, linear arboricity, and Tuza | [General discovery suite](general_discovery_2026_10_06/README.md) with a ProofGraph single-stream control |
| Wegner square coloring | [Structural-discovery comparison](wegner_delta4_2026_10_04/README.md) and [batch review](../docs/research/BATCH_REVIEW_2026_10_06.md) |
| Stahl multicoloring | [Frozen finite comparison](stahl_k4_2026_10_03/README.md) and [source qualification](../docs/history/development/MAINLINE_BENCHMARK_AUDIT_2026_10_03.md) |

These briefs reflect the literature checks at the time of preparation. Review a
problem's current status before using it for new discovery. Use the recorded
commit or tag for a replay. Record any changes to the brief, model, inference
allowance, tools, and resource limits as a new experimental condition.

Earlier pilots and acceptance records are linked from the
[experiment archive](../docs/history/README.md#experiments). The
[experiment harness guide](../docs/PROOF_EXPERIMENTS.md) covers offline calibration
and independent grading of prepared trial matrices.
