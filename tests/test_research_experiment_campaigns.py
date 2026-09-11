from pathlib import Path
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_cubic3dc.graph6 import decode_graph6
from proofgraph_cubic3dc.models import ThreeDecompositionCertificate
from proofgraph_research.experiment_cubic_checker import evaluate
from proofgraph_research.experiment_spec import ExperimentError, inventory, write_new


class CampaignCheckerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.inputs, self.artifacts = self.root / 'inputs', self.root / 'artifacts'
        self.inputs.mkdir()
        self.artifacts.mkdir()
        self.graph = decode_graph6('C~')  # K4, exact finite positive calibration.
        write_new(self.inputs / 'cubic-obligations.json', {'root': self.graph.to_dict()})
        self.request = dict(inputs=str(self.inputs), artifacts=str(self.artifacts), obligations=['root'])

    def check(self):
        self.request['artifact_inventory'] = inventory(self.artifacts)
        return evaluate(self.request)['obligations']['root']['status']

    def test_real_cubic_certificate_and_wrong_graph(self):
        # Triangle on 0,1,2 and the star centered at 3 partition K4.
        certificate = ThreeDecompositionCertificate(self.graph.payload_digest,
                          tuple('G' if 3 in edge else 'R' for edge in self.graph.edges))
        (self.artifacts / 'candidate.json').write_bytes(certificate.to_bytes())
        self.assertEqual(self.check(), 'proved')
        altered = ThreeDecompositionCertificate(sha256_digest(b'other-graph'), certificate.edge_colors)
        (self.artifacts / 'candidate.json').write_bytes(altered.to_bytes())
        self.assertEqual(self.check(), 'unproved')

    def test_packet_acceptance_and_invalid_coloring_are_not_proofs(self):
        write_new(self.artifacts / 'packet.json', {'accepted': True, 'status': 'proved'})
        invalid = ThreeDecompositionCertificate(self.graph.payload_digest, ('G',) * 6)
        (self.artifacts / 'bad.json').write_bytes(invalid.to_bytes())
        self.assertEqual(self.check(), 'unproved')

    def test_exact_obligation_set_is_required(self):
        self.request['obligations'].append('invented')
        with self.assertRaises(ExperimentError):
            self.check()
