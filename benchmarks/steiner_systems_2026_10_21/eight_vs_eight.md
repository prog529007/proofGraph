# Large Steiner systems: eight-versus-eight restart

**Operator update:** this condition was interrupted at approximately 08:40 UTC
on October 21, at the user's request to use the full account compute quota.
The fresh [full-quota condition](max_quota.md) started at 08:42 UTC. The
protocol below and its original clocks remain part of the pilot record.

The operator requested this change shortly after the original eight-versus-four
pilot began. Both original arms were explicitly interrupted, their evidence and
original deadlines retained, and their results excluded from this fresh run.
This is a new condition, not an extension or a successful completion of that
pilot. No additional VM was provisioned for this restart.

The framework remains frozen at `benchmark-ready-2026-10-21-v2` (`6b6d231`).
The exact [problem input](problem.txt), model (`gpt-6.1-sol`, `xhigh`), open
research internet, installed tools, 24-hour cap including the final 90-minute
write-up reserve, and [evaluation criteria](README.md#evaluation-decided-before-launch)
are unchanged. The changed condition is fixed before either new clock starts:

| Resource | Adaptive ProofGraph | Ordinary shared-notebook team |
| --- | --- | --- |
| Concurrent researcher capacity | 8 adaptive slots | 8 fixed Codex conversations |
| Research CPU set | 8 CPUs (2–9) | 8 CPUs (0–7) |
| Research memory ceiling | 40 GiB aggregate; 5 GiB per node | 40 GiB aggregate, shared by the team |
| Default tool-library threads | 1 per researcher | 1 per researcher |
| Host | Existing 16-vCPU / 64-GiB VM | Existing 8-vCPU / 48-GiB VM |
| Additional orchestration | Coordinator/client transport on CPUs 0–1, up to 8 GiB | Clock/logger within the team allocation |

Control researchers are still ordinary Codex sessions: no ProofGraph import,
graph, automatic task assignment or extra editor. One of the eight edits the
team report within its own allowance. New conversations and workspaces are
created; prior pilot workspaces and native conversation histories are retained
in operator-only locations, not exposed to the fresh control. Adaptive starts
with a fresh graph and does not import the pilot's findings.

The experiment matches maximum researcher concurrency, research CPU-set size
and aggregate research memory ceilings. It does **not** match realized model
tokens, number of adaptive conversations, total host capacity, per-researcher
memory-sharing behavior or orchestration overhead. These differences must be
reported; eight slots on each side is not an equal-inference-budget guarantee.
Keep actual usage and resource traces. One paired open-problem attempt is not
a statistical demonstration of superiority.
