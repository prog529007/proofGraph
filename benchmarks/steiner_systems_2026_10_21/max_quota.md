# Large Steiner systems: full-account-quota restart

This condition was selected before launch at the user's request to use the
available UpCloud compute quota. The account permits 32 vCPUs and 128 GiB RAM.
The preceding [eight-versus-eight pilot](eight_vs_eight.md) used 28 vCPUs and
128 GiB across three servers, including an older six-hour control. The older
control must finish and its evidence be archived before its allocation is
released. The Steiner control server can then grow from 8 vCPUs / 48 GiB to
16 vCPUs / 64 GiB. No additional server or researcher login is required.

Both Steiner arms restart with fresh workspaces, conversations and 24-hour
clocks. The previous attempts remain operator-interrupted pilots with their
own records; their mathematical findings are not imported into this condition.
An operational receipt records when the handover and actual launch occur.

| Setting | Adaptive ProofGraph | Shared-notebook control |
| --- | --- | --- |
| Host | 16 vCPUs, 64 GiB RAM | 16 vCPUs, 64 GiB RAM |
| Researcher capacity | Eight concurrent adaptive slots | Eight fixed Codex conversations |
| Research CPU access | All 16 CPUs, shared with orchestration | All 16 CPUs, shared with logging |
| Research memory ceiling | 52 GiB aggregate; 6.5 GiB per node | 52 GiB aggregate, shared by the team |
| Tool-library thread default | 2 per researcher | 2 per researcher |
| Model | `gpt-6.1-sol`, `xhigh` | Same |
| Wall-clock allowance | 24 hours including final 90-minute synthesis reserve | Same |
| Research internet | Open | Open |

The adaptive coordinator has a separate 6-GiB ceiling on the same host, not
extra hardware. Admission reserves 8 GiB outside node memory ceilings; physical
RAM above the research pool supports the coordinator, OS and other services.
The research CPU sets are not pinned to two CPUs per worker: a worker can use
idle cores for a computation. Thread defaults discourage accidental library
oversubscription, not deliberate larger computational jobs.

The framework and helper code remain pinned to
`benchmark-ready-2026-10-21-v2` (`6b6d231`). The [problem input](problem.txt),
installed mathematical tools, hourly checkpoints and
[predeclared evaluation](README.md#evaluation-decided-before-launch) are
unchanged. Control researchers use only ordinary Codex sessions and shared
files; one of the eight is the editor. There is no extra synthesis researcher,
ProofGraph dependency, automatic task router or graph in the control.

This allocates the full CPU/RAM quota to the two benchmark hosts. It does not
promise constant CPU utilization: inference is remote and some research is
serial. Nor does matching hosts and maximum researcher concurrency match
actual token expenditure, conversation count, overhead or per-researcher
memory flexibility. Record those differences alongside mathematical outcomes.
The 400-GiB adaptive and 300-GiB control disks are retained; storage quota is
not filled with unnecessary disks. Prior-run disks and archives are preserved.
