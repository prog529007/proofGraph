# Adaptive Hajos delta-six V9 continuation

V9 is a fresh 24-hour adaptive campaign seeded from V8's frozen final
frontier. It does not resume V8's broker, leases, identities, or exhausted
deadline.

The generated problem contains a deterministic, content-addressed archive of:

- all 498 adaptive records and the strict replayed 141-node/539-edge snapshot;
- all 35 checker-accepted packets and every output declared in their bound
  submissions;
- the exact launch, final status, checker results, and terminal records; and
- compact recovery workspaces for failed terminal ordinals 28, 32, and 37,
  explicitly marked unaccepted and authority-inert.

Raw Codex event logs, prompts, request material, and stderr from failed nodes
are deliberately omitted. The final deadline-killed ordinal-37 workspace is
complete: its manifest and all 19 referenced blobs are included. Its
`TerminalBranchPredicates.lean` is unfinished recovery material, not a checked
V8 result.

V9's first priority is to recover, compile, repair, and independently verify
that graph-level terminal-predicate work. The next causal join should integrate
it with V8's accepted provenance classifier and rotation adapters, then with
the conditional eleven-branch assembly. The prompt explicitly forbids
replacing this mathematical boundary with another conditional wrapper.

Build the frozen target before launch:

```sh
PYTHONPATH=src python3 problems/adaptive_hajos_delta6_v9_2026_09_03/build.py
```

The builder opens V8's ledger read-only and immutable, validates every
canonical record identity, performs strict adaptive replay, pins all chain
heads/counts/final-status identities, checks accepted submission bytes against
the CAS, validates each failed workspace manifest against its quarantine
blobs, and then emits a deterministic USTAR/XZ/base64 target under the 8 MiB
launcher boundary.

For the frozen default V8 root, the generated target is 8,027,851 bytes,
leaving 360,757 bytes of headroom. Its digest is
`sha256:647446a6acc0cfba0eba70ba606e0993e6b219437b341cc8e245466f61af9a73`.

Launch as root with:

```sh
problems/adaptive_hajos_delta6_v9_2026_09_03/launch.sh
```

The launcher uses the same full-strength Codex worker and containment envelope
as V8: one active node at a time, unlimited adaptive node/depth counts until a
fixed 24-hour campaign deadline, 90 minutes per node, 20 GiB memory-high,
24 GiB memory-max, and 8 GiB swap. It binds the UI to `127.0.0.1:8785`,
preserving the existing SSH tunnel convention now that V8's listener is gone.
