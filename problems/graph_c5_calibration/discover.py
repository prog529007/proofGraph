"""Deterministic, stdlib-only untrusted producer for the C5 candidate."""

from __future__ import annotations

import os
from pathlib import Path
import sys


sys.dont_write_bytecode = True

# The producer is intentionally untrusted.  The campaign imports these exact
# bytes only after the registered graph model and two semantic checkers replay
# every certificate.  Keeping the producer dependency-free also makes its
# sandbox inputs honest and explicit.
CANDIDATE_BYTES = (
    b'{"canonicalization_certificate":{"algorithm":"exhaustive-lex-upper-triangle-v1",'
    b'"canonical_bits":"0011101100","canonical_payload_digest":"sha256:'
    b'103817bf0e9a6e06d30a6adfc4d87cf95462d065bcf0f28a87e49d23fa62364c",'
    b'"old_to_new":[0,1,2,3,4],"schema_version":1,"source_payload_digest":"sha256:'
    b'103817bf0e9a6e06d30a6adfc4d87cf95462d065bcf0f28a87e49d23fa62364c"},'
    b'"graph":{"edges":[[0,3],[0,4],[1,2],[1,4],[2,3]],"schema_version":1,'
    b'"vertex_count":5},"odd_cycle_witness":{"cycle_vertices":[0,3,2,1,4],'
    b'"graph_payload_digest":"sha256:'
    b'103817bf0e9a6e06d30a6adfc4d87cf95462d065bcf0f28a87e49d23fa62364c",'
    b'"schema_version":1},"schema_version":1,"vertex_minimality_certificate":{'
    b'"checked_count":76,"counterexample_graph_payload_digest":"sha256:'
    b'103817bf0e9a6e06d30a6adfc4d87cf95462d065bcf0f28a87e49d23fa62364c",'
    b'"counterexample_masks":[],"encoding":"upper-triangle-mask-lsb0-v1",'
    b'"measure":"vertex_count","predicate":"triangle-free-and-non-bipartite-v1",'
    b'"ranges":[{"start_mask":0,"stop_mask":1,"vertex_count":0},{"start_mask":0,'
    b'"stop_mask":1,"vertex_count":1},{"start_mask":0,"stop_mask":2,'
    b'"vertex_count":2},{"start_mask":0,"stop_mask":8,"vertex_count":3},{'
    b'"start_mask":0,"stop_mask":64,"vertex_count":4}],"schema_version":1}}'
)


def generate_candidate() -> bytes:
    return CANDIDATE_BYTES


def emit_candidate(candidate: bytes) -> None:
    if type(candidate) is not bytes:
        raise TypeError("C5 producer output must be exact bytes")
    output_root = os.environ.get("PROOFGRAPH_OUTPUT_DIR")
    if output_root is None:
        sys.stdout.buffer.write(candidate)
        return
    (Path(output_root) / "candidate.json").write_bytes(candidate)


def main() -> int:
    emit_candidate(generate_candidate())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
