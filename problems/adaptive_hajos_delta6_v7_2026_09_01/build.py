#!/usr/bin/env python3
"""Build the exact V7 continuation target from retained V6 CAS objects."""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path


DEFAULT_CAS_ROOT = Path(
    "/root/proofgraph-runs/adaptive-hajos-delta6-v6-20260901/objects/"
    "v1/objects/sha256"
)
MAX_PROBLEM_BYTES = 8 * 1024 * 1024

ARTIFACTS = (
    (
        "checked-packet.json",
        "7c07317bdc7a15594488e69923804b43da6b7e6f0ae0011a836c3904f80fbf56",
    ),
    (
        "checkpoint-manifest.json",
        "77a0098ba1a894f04daa5f42a2634cb16d52ed857b225f7568dfc1a2736b570b",
    ),
    (
        "joined-order13-audit.md",
        "6f172f590260116a5a5f944a8b2cd1ae561ba5b116362eac4858d20e133fa5ad",
    ),
    (
        "verification.json",
        "1058d60a9b29d04b3023182b20b17e552ffe7ded064c61f650a4351143450a4c",
    ),
    (
        "verify_join.py",
        "6b0ea1850854ae31f19a696fb6e4f9f1d6aef4a3137a6a8db5d5a902bb1edc05",
    ),
    (
        "CloseLocalInterfaces.lean",
        "132277dfe0d22b1d80dd5e22f28bde99bbcda607ee9204dfff06ce5951c6ea87",
    ),
    (
        "JoinedOrder13.lean",
        "a5a429f47d3a03223ae29a5d9bf74f397f86b46c822f834461d2ac7824a4ae2d",
    ),
    (
        "JoinedOrder13Audit.lean",
        "3c5c2e346512a7646f3cb23f6570cfc3dc2a0203e58ecd3baf5820ad56d262b5",
    ),
    (
        "JoinedOrder13Global.lean",
        "4efb12ff3748b6de908bbb544f9d01b480571ad3586f18a688f47f69cda4950e",
    ),
    (
        "OddReductionArithmetic.lean",
        "2096bfe2b7f4aa89938161b57c4b10607f23b4f5ba2c07e5f6881289d5c9c5db",
    ),
    (
        "SelectiveOddReduction.lean",
        "c784f71c918c655dcd3dc9dce4d7388ebf9e7e08eaa3cf4c8f4ddf03d9314fd3",
    ),
    (
        "check_low_degree.py",
        "03746be6b2bc1764ad1bda2addab660f004abeb25162a4e991dffc2e25641e66",
    ),
    (
        "scan13.cpp",
        "1fdb5366427b65ea1e46ae54990d7a6b3d305937e118e3aac82c9e8a30b047e5",
    ),
    (
        "computation.md",
        "5cbfe59ff36ad237fd15e1e75d3203bb074d087f5754e13ff555177f33b4009a",
    ),
    (
        "progress.md",
        "6343088a7e1074613c8b90d1e08c92caed0b69ee2c7adcfb0930e53b731f92ff",
    ),
    (
        "check13.py",
        "ad7e5bae9d9c5ef96e0197d547e462933942f100f3e0b1d92ba8bbf1003053da",
    ),
    (
        "order13-proof.md",
        "c4576eba04eb8311df3638dc8edcd020379080ff3d2945b93cd4e0a2e3a95998",
    ),
    (
        "audit_close.py",
        "d2584230a55558f52a48c27e6007cc0bcdf0c9e5ad35b4a8e6498d5ee2672183",
    ),
)

PREAMBLE = """Adaptive ProofGraph V7: continue Hajós maximum-degree-six research from V6

Frozen mathematical target
--------------------------

Let G be a connected finite loopless simple undirected Eulerian graph on n
vertices with maximum degree at most 6. Prove or disprove that E(G) has an
exact edge partition into at most floor((n - 1) / 2) simple cycles.

Graphs are finite, undirected, simple, and loopless. A cycle is simple. A cycle
decomposition consists of pairwise edge-disjoint cycles whose union is exactly
E(G). The parity and rounding in floor((n - 1) / 2) are part of the target.

Purpose and epistemic status
----------------------------

This is a fresh, identity-clean continuation of the strongest checked V6
result. V6 stopped later because an unrelated broker lease was starved before
its Codex process launched. The checked result below completed and was durably
accepted before that operational failure.

Nothing in this dossier is mathematical authority. The adaptive packet checker
validated packet shape, exact bindings, and resource telemetry, not the truth
of the mathematics. Independently replay or criticize claims where useful, but
do not throw away the audited V6 handoff and repeat the whole campaign by
default. Use parallel successor lanes to internalize the two remaining
premises and to push beyond order 13.

Exact V6 provenance
-------------------

* original V5 target: sha256:44d920c37fa6fa4f6d62a08508b209d1ff9b1b670ec0189ebff6e980f12a6ea8
* exploration: sha256:4f02b2774762d6d8ae2698845f1b833294d961c078c83de7f630627a8337b4ce
* source node: sha256:3b7fb6727daa38c764fe49e67d56692e9ded3def15bdd0c1816100a9d198f9f4
* child campaign: sha256:f0a0d4e7f12ccf17a23773e7c20b90376c548837b64993fbeb5f4eae00bd6633
* submission: sha256:a7df5d7016add906e32ffcd2eb3497306e098e62327c1ecc9c738f7bedefaa90
* check result: sha256:ed5ba55d6e1cf5bff195ce5233c2fbc8d8d75b98b03679728330ed0ccc7d5edc
* node terminal: sha256:81cb7902a1e0e479ba8425616703ddcb876ad7c74af296da68e3073864759b91
* checked packet: sha256:7c07317bdc7a15594488e69923804b43da6b7e6f0ae0011a836c3904f80fbf56
* workspace checkpoint: sha256:77a0098ba1a894f04daa5f42a2634cb16d52ed857b225f7568dfc1a2736b570b
* checker verdict: valid_candidate (adaptive-research-packet-valid)

The source node was `Verify [verify_joined_order13_candidate]`: independently
stress-test the joined conditional order-13 theorem and its exact component
extraction. The checked packet embedded below is the runner-patched packet,
not the worker's earlier pre-checkpoint packet.

Strongest checked V6 result
---------------------------

V6 independently verified the exact joined conditional order-13 theorem
without finding a defect. In Lean 4.32.2, `order13_joined_conditional` states
that a finite simple graph G of order 13 which is connected, Eulerian, and has
maximum degree at most 6 admits a cycle decomposition into at most
`(G.order - 1) / 2` cycles, assuming exactly
`PublishedConnectedBaselineThrough 12` and `FiniteRegularOrder13Input`.

Neither a low-degree certificate, `CompleteSpliceAnalysis`, graph signature,
component list, `LiftsAtMostOne`, `NoIsolated`, nor an FGH premise is an
argument of the final declaration. The theorem and its concrete families
report only `propext`, `Classical.choice`, and `Quot.sound`; the audit found no
`sorryAx` or user axiom.

Independent finite checking covered all 64 degree-four status words (37
two-added, 26 mixed, and one K4) and both degree-two statuses. Retained splice
checks covered 32,768 toggle graphs, 4,712 same-cycle orders, 204 exact list
selections, and 13,570 K4 selected-cycle orders. A separate implementation
exhaustively checked all 33,868 labelled simple graphs through order six and
34,964 nontrivial component occurrences. A Lean bow-tie regression confirms
that the repaired component extractor rejects the former overlapping
pseudo-components.

The known mismatch between the statement and proof wording of FGH Lemma 9 is
isolated. The joined theorem does not assume that lemma and instead uses
selectively constructed transforms.

This is not yet an unconditional order-13 proof. The HNS through-order-12
baseline and the connected 6-regular order-13 finite result remain explicit
external premises. The arbitrary-order target remains open, especially the
even-order no-spare-cycle cases and odd 6-regular cores above order 13.

Primary adaptive obligations
----------------------------

1. `internalize_finite_regular13` (formalization, priority 980): discharge the
   finite connected 6-regular order-13 premise. Produce a replayable
   certificate corpus and checked exhaustiveness/isomorphism-transfer bridge
   constructing `FiniteRegularOrder13Input`, or isolate an exact minimal
   trusted-computation interface.
2. `internalize_published_baseline12` (formalization, priority 950): discharge
   the published connected baseline premise. Produce a formal theorem or exact
   translation bridge from HNS through order 12 to
   `PublishedConnectedBaselineThrough 12`, with conventions and computational
   dependencies explicit.
3. `extend_beyond_order13` (deepen, priority 880): use the audited transforms
   and extraction to advance either the even-order obstruction or larger odd
   6-regular cores. Seek a reusable structural reduction, not merely a larger
   opaque enumeration.

These were exact V6 successor proposals but remained undecided at shutdown.
They are recommendations, not a restriction: create critics, joins, repairs,
or alternative promising lanes when the evidence supports them. Preserve the
distinction between a conditional declaration, a replayable finite premise,
and the arbitrary-order theorem.

Relevant primary sources to verify live
---------------------------------------

* Heinrich, Natale, Streicher, "Hajós' cycle conjecture for small graphs",
  arXiv:1705.08724: https://arxiv.org/abs/1705.08724
* Fuchs, Gellert, Heinrich, "Cycle decompositions of pathwidth-6 graphs",
  arXiv:1705.07066: https://arxiv.org/abs/1705.07066
* official nauty and Traces project: https://pallini.di.uniroma1.it/

The node has live internet research and the full declared Python, shell, Lean,
CaDiCaL, and C/C++ toolchain. Use them without artificial restrictions within
the finite node budget. Return a checked adaptive packet with concrete
progress, honest blockers, retained reproducibility artifacts, and causally
justified successor intents.

Embedded V6 handoff artifacts
-----------------------------

The following UTF-8 artifacts are embedded verbatim because the current local
launcher exposes only `problem.txt` to the root node. Each boundary records the
SHA-256 of the exact bytes between it. Reconstruct files in the node workspace
when compilation or independent replay is useful.
"""


def _object_path(cas_root: Path, digest: str) -> Path:
    return cas_root / digest[:2] / digest[2:]


def _checked_utf8(cas_root: Path, name: str, digest: str) -> str:
    payload = _object_path(cas_root, digest).read_bytes()
    actual = hashlib.sha256(payload).hexdigest()
    if actual != digest:
        raise ValueError(f"V6 artifact {name} has digest {actual}, expected {digest}")
    try:
        return payload.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"V6 artifact {name} is not UTF-8") from exc


def build(cas_root: Path) -> bytes:
    chunks = [PREAMBLE.rstrip(), ""]
    for name, digest in ARTIFACTS:
        text = _checked_utf8(cas_root, name, digest)
        payload_size = len(text.encode("utf-8"))
        chunks.append(
            f"===== BEGIN V6 ARTIFACT {name} sha256:{digest} bytes:{payload_size} ====="
        )
        chunks.append(text.rstrip("\n"))
        chunks.append(
            f"===== END V6 ARTIFACT {name} sha256:{digest} ====="
        )
        chunks.append("")
    payload = ("\n".join(chunks).rstrip() + "\n").encode("utf-8")
    if len(payload) > MAX_PROBLEM_BYTES:
        raise ValueError("generated V7 problem exceeds the launcher input bound")
    return payload


def _write_atomic(path: Path, payload: bytes) -> None:
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    with temporary.open("xb") as handle:
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cas-root", type=Path, default=DEFAULT_CAS_ROOT)
    parser.add_argument(
        "--output",
        type=Path,
        default=Path(__file__).with_name("problem.txt"),
    )
    args = parser.parse_args()
    payload = build(args.cas_root.expanduser().resolve(strict=True))
    _write_atomic(args.output, payload)
    print(f"{hashlib.sha256(payload).hexdigest()}  {args.output}")
    print(f"{len(payload)} bytes; {len(ARTIFACTS)} exact V6 artifacts")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
