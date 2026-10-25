# Antimagic trees: 24-hour open research benchmark

The target is the general antimagic tree conjecture: every finite tree other than
the two-vertex tree has a bijection from its edges to `1, ..., m` such that all
vertex incident-label sums differ. The [problem statement](problem.txt) imposes no
small-order or special-family restriction.

Three arms run independently: adaptive ProofGraph with eight concurrent worker
slots, eight native Codex researchers sharing a notebook, and a native solo Codex
researcher. All use `gpt-6.1-sol` at `xhigh` with internet research enabled. The
24-hour allowance includes a final 90-minute synthesis period. Adaptive node count
and depth are unbounded within the elapsed and resource budgets.

The [protocol](protocol.json) defines the comparison. The controls use standalone
native harnesses without importing ProofGraph research code. They share a control
host, which must be disclosed alongside actual CPU, memory and model usage.

The [launch record](launch.json) records a startup delay in the adaptive arm before
any adaptive campaign or mathematical model call. Its own full 24-hour deadline is
retained; the controls' clocks were not reset. The [finite checker](check_submission.py)
validates submitted integer labelings independently of any claimed universal proof.
No mathematical result is claimed by the launch record.
