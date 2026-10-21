# Supplemental single-Codex control on the shared control host

After the [full-quota eight-versus-eight run](max_quota.md) started, the user
requested an additional ordinary single-Codex control on the same control VM.
This is a supplemental third arm, not a replacement or restart of either
existing arm. Its own launch receipt records the later start and full 24-hour
allowance. No findings from another arm are provided to it.

The host-load sample before launch showed about 25.5% CPU utilization on the
16-vCPU machine (the team consumed about 4.07 cores over 12 seconds). The team
cgroup used approximately 3.9 GiB of memory, with a peak of 4.6 GiB, and the
guest reported about 60 GiB available. This is evidence of headroom at launch,
not a prediction that computational demand will remain low.

The extra control has:

- One ordinary native Codex conversation, resumed in the same thread with
  fixed continue/write-up reminders; no delegation, ProofGraph import, graph,
  memory packets, automated research routing or extra synthesis researcher.
- The same [problem bytes](problem.txt), installed mathematical tools, open
  research internet, `gpt-6.1-sol` at `xhigh`, and frozen helper from
  `benchmark-ready-2026-10-21-v2` (`6b6d231`).
- A fresh 24-hour cap, including the final 90 minutes for checking and write-up.
- A four-core-equivalent aggregate CPU quota, access to the host CPU set,
  two default tool-library threads, an 8-GiB memory ceiling and no swap.
- A separate Unix account, private home and workspace, private temporary
  directory, and no membership in the eight-person team's sharing group.
  Read access to the team's run directory is denied; team users likewise
  cannot read this control's workspace. Credentials and native histories are
  separate, and hourly passive checkpoints remain operator-only.

The existing team retains its 16-CPU access and 52-GiB memory ceiling. Its clock
and configuration are not reset. The combined 60-GiB memory ceilings leave
space for the operating system on the approximately 62.75-GiB usable guest.
The host's automatic stop is deferred until both controls' deadlines and
shutdown buffers have elapsed; the adaptive host's stop schedule is unchanged.

This changes the co-location condition partway into the team run. Shared CPU,
storage, memory bandwidth and model-account quota can affect results. The solo
arm has a smaller compute ceiling and a later start. Report this intervention,
elapsed research time, resource traces and available model usage; do not call
the three arms strictly resource-matched or claim the addition had zero effect.
Use the same [mathematical evaluation criteria](README.md#evaluation-decided-before-launch).
