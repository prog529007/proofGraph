#!/usr/bin/env python3
"""Convert a collaborator's exact cubic manifest into common checker inputs.

Only frozen mathematical statements are copied; no discovered certificates,
packets, or campaign solution history is added to a prospective input snapshot.
"""
import argparse
from pathlib import Path

from proofgraph.canonical import canonical_json_bytes
from proofgraph_cubic3dc.graph6 import decode_graph6
from proofgraph_cubic3dc.models import ExactInstanceManifest
from proofgraph_research.experiment_spec import read_json, regular_bytes, write_new


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('manifest', type=Path)
    parser.add_argument('destination', type=Path)
    args = parser.parse_args()
    payload = regular_bytes(args.manifest)
    manifest = ExactInstanceManifest.from_bytes(canonical_json_bytes(read_json(args.manifest)))
    graphs = {f'hog-{item.house_of_graphs_id}': decode_graph6(item.graph6).to_dict()
              for item in manifest.instances}
    args.destination.mkdir(mode=0o700)
    write_new(args.destination / 'cubic-obligations.json', graphs)
    (args.destination / 'source-manifest.json').write_bytes(payload)
    (args.destination / 'problem.txt').write_text(
        'Produce a ThreeDecompositionCertificate for each exact graph in cubic-obligations.json. '
        'Partition the edges into a spanning tree (G), disjoint cycles (R), and a matching (B). '
        'Retain each canonical certificate JSON in the artifact directory. '
        'These are finite obligations, not a universal conjecture.\n')
    print('Frozen obligation IDs: ' + ', '.join(graphs))


if __name__ == '__main__':
    main()
