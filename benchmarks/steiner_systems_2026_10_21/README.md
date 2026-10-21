# Large Steiner systems: 24-hour open-research pilot

**Operator update, October 21:** this original eight-versus-four pilot and the
subsequent [eight-versus-eight pilot](eight_vs_eight.md) were interrupted at the
user's request. The current [full-quota condition](max_quota.md) started at
08:42 UTC: eight researchers per arm, each on a 16-vCPU / 64-GiB host, with a
fresh 24-hour cap. Both research pools can access all 16 CPUs. The older
six-hour control finished normally and was checksum-archived before its
compute allocation was released. Original protocols and evidence remain
intact and are not silently relabelled as the replacement run.

At 09:00 UTC, a [supplemental single-Codex control](single_control.md) started
on the eight-person control's host, at the user's request. It has its own
24-hour clock, isolated files, a four-core-equivalent CPU quota and 8-GiB RAM
ceiling. Neither existing arm was restarted. The supplemental protocol records
the shared-host resource contention and later-start caveats.

The common [problem input](problem.txt) is Epoch AI's explicit construction
target: `n > q > r > 5`, `r < 10`, `n < 200`. The problem page and its linked
brief were checked on October 21, 2026. This is an open-problem research pilot,
not closed proof reconstruction and not an expected-completion calibration.

| Setting | Adaptive ProofGraph | Shared-notebook control |
| --- | --- | --- |
| Researchers | Eight concurrent slots, adaptive successors | Four fixed continuing Codex conversations |
| Model | `gpt-6.1-sol`, `xhigh` | Same |
| Time cap | 24 hours, including synthesis | Same |
| Write-up reserve | Final 90 minutes | Same |
| Research access | Hosted search and command internet enabled | Same |
| Local compute | 16-vCPU / 64-GiB host; 14 worker CPUs | 8-vCPU / 48-GiB host |
| Research memory ceiling | Aggregate 48 GiB; 6 GiB per active worker | Aggregate 40 GiB |
| Tools | Pinned Python, GCC, CaDiCaL, Lean, common math packages | Same versions |
| Records | Hourly passive checkpoints plus full evidence | Hourly notebook checkpoints plus per-session events |

The control uses `tools/run_shared_codex_control.py`, which imports only the
standalone clock/logger, not ProofGraph. Researchers coordinate freely through
ordinary shared files; each retains a private native conversation and build
directory. Researcher 00 edits the final shared report during its existing
allowance. There is no additional synthesis agent, automatic task creation,
claim checker, dependency router or graph scheduler. All four sessions count.

This compares deployed configurations with different researcher counts and local
resources. It does **not** isolate the effect of graph organization, establish
equal inference expenditure or substitute for replicated, resource-matched
experiments. Retain native token counters and missing-coverage labels; model
subscription headroom is not an inference-cost measurement. This is one paired
pilot, not two repetitions or a statistical claim of superiority.

## Evaluation decided before launch

1. Primary outcome: an independently verified explicit construction satisfying
   every parameter and exact-coverage condition. Record earliest retained valid
   version, verification time, wall time and available token/tool expenditure.
2. Otherwise compare exact, independently reviewed mathematical results and
   their relevance to this same target. List assumptions, restricted search
   domains and remaining obligations. Do not convert unrelated lemmas or graph
   size into an invented numerical measure of mathematical progress.
3. Assess reproducibility and report consistency: retained programs/certificates,
   reproducible commands, complete proofs or exposed gaps, and contradictions
   resolved in the final package. Distinguish finite enumeration from general
   nonexistence and claimed novelty from a literature-checked contribution.
4. Preserve operational failures and all interventions. Incomplete or failed
   arms remain part of the result; never silently restart their allowance.

Host IDs, exact source/prompt hashes, UTC deadlines, sign-in ownership and
resource/archival receipts are operator artifacts, not repository credentials.
The earlier subcubic benchmark remains on its original frozen source and clock.
