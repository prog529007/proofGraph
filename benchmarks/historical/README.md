# Historical benchmark traces (Phase 0 draft)

This directory records a selected, hash-addressed reconstruction of the two
projects that motivated ProofGraph:

- `ramsey/`: the odd-parameter doubly saturated Ramsey graph proof in
  `/root/ramsey`;
- `ssnc/`: the exact minimum-outdegree-eight Seymour second-neighborhood
  proof in `/root/ssnc` and its separately retained certificate corpus.

Each `trace.json` pins the observed source snapshot, selected decisive,
intermediate, and failed or inconclusive artifacts, a chronology, and the
known trust path. Every chronology event is explicitly marked
`contemporaneous` or `reconstructed`, names at least one hash-addressed
artifact, and carries explicit predecessor-event edges. Multiple roots are
allowed when historical order is unknown; array order is not silently treated
as stronger evidence. The inventories are intentionally partial: an entry
means “selected for the initial trace,” not “the complete dependency closure.”

Each `withholding_manifest.draft.json` is a candidate leakage-control policy
for a future historical replay benchmark. It is not frozen and must not yet
be used to claim a clean-room evaluation. In particular, the Ramsey history
is largely squashed into one Git commit and its paper draft is currently
untracked, while the SSNC Git repository intentionally excludes almost all
of its roughly 22 GiB certificate tree. Both drafts list the remaining
chronology, dependency-closure, packaging, and contamination checks.

The provisional v0 documents make every still-unmade preregistration decision
explicit. Traces contain unresolved inventories for later refinements,
planted-false refinements, and leakage-free snapshots. Withholding manifests
contain unresolved parameter sets, allowed knowledge snapshots and cutoff,
resource/trial budgets, and success thresholds. Empty values in those blocks
mean “not yet decided,” not “unbounded” or “not applicable.” In the canonical
status and contract blocks, and through reserved top-level status aliases, the
v0 validator rejects completion, freezing, or resolved-input claims. A
reviewed final benchmark will require a new, frozen schema rather than
relabelling one of these draft files.

## Current replay evidence

The traces distinguish historical reports from checks observed during this
Phase 0 pass:

- Ramsey's exact tracked HEAD was exported to a fresh temporary directory and
  `python3 verify_all.py` passed its Python and freshly compiled C++
  certificate checks under Python 3.14.4 and g++ 15.2.0. The raw log was not
  retained as a signed reproduction record. The Lean build was not replayed;
  the installed project package directories are live symlinks into the SSNC
  workspace and therefore are neither self-contained nor leakage-isolated.
- SSNC's current workspace passed the final-input closure audit, both retained
  SHA-256 manifests, and the fail-closed `ProofAudit.lean` check. These checks
  used the existing build/dependency cache. No clean Lean build or independent
  external replay of all 95 CNF/LRAT pairs was performed, because the
  source-pinned checker binary was not present.

These observations strengthen the reconstruction but do not freeze either
benchmark or satisfy the Phase 0 exit condition.

## Reproducible checks

All recorded file digests are SHA-256 over raw file bytes. Paths are relative
to the trace's `source_root` unless `path_kind` says `absolute_external`.
The tracked-patch digest is SHA-256 over the exact bytes emitted by:

```sh
git -C SOURCE_ROOT diff --binary HEAD | sha256sum
```

The status digest is SHA-256 over the exact bytes emitted by:

```sh
git -C SOURCE_ROOT status --porcelain=v1 --untracked-files=all | sha256sum
```

Recheck an inventoried file from its source repository with:

```sh
sha256sum RELATIVE_PATH
```

Validate every JSON document with the standard library:

```sh
python3 -c 'import json, pathlib; [json.loads(p.read_text(encoding="utf-8")) for p in pathlib.Path("benchmarks/historical").rglob("*.json")]'
```

For a deterministic canonical byte representation, parse a document and
serialize it as UTF-8 with sorted keys, no insignificant whitespace, and
`ensure_ascii=False`:

```sh
python3 -c 'import json,pathlib,sys; p=pathlib.Path(sys.argv[1]); o=json.loads(p.read_text(encoding="utf-8")); sys.stdout.buffer.write(json.dumps(o,ensure_ascii=False,sort_keys=True,separators=(",",":")).encode("utf-8"))' benchmarks/historical/ramsey/trace.json
```

That command defines the Phase 0 canonicalization convention; no canonical
digest is frozen yet.

ProofGraph performs the stricter cross-document validation used in CI without
requiring access to the historical source workspaces:

```sh
PYTHONPATH=src python3 -m proofgraph.cli historical check
```

Normal collection validation requires exactly one trace and one withholding
manifest for every benchmark it sees. `--allow-fragments` exists only for an
explicitly selected trace, or a paired trace/manifest fragment, during focused
development; it does not produce a complete-corpus verdict.

An opt-in source audit additionally streams every selected file through
SHA-256 and rechecks each declared Git HEAD, commit metadata and history,
porcelain-status digest, tracked patch, changed HEAD blob, and structured
complete-HEAD inventory where one is declared:

```sh
PYTHONPATH=src python3 -m proofgraph.cli historical check --recheck-sources
```

The latter reads the large SSNC archive once per document that declares it,
so it is intentionally not the default validation path.

## Why Phase 0 remains open

The current files establish inspectable scaffolding, not a benchmark seal.
Before freezing either withholding manifest, the project still needs a
complete transitive source/artifact inventory, author-confirmed chronology,
a clean replay from immutable source bundles, a precise release/withhold
boundary for each benchmark mode, and a leakage scan of prompts, caches,
Git history, generated files, publications, and external archives. The SSNC
certificate corpus also needs a durable published location, and the Ramsey
paper draft needs an immutable source identity.
