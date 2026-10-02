import copy
from pathlib import Path
import unittest

from proofgraph_research.experiment_library import export_library
from proofgraph_research.experiment_runner import report, run
from proofgraph_research.experiment_spec import ExperimentError, freeze, read_json, write_new
from tests import test_research_experiment as fixtures


class LibraryTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.ExperimentTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.base = self.fixture.base

    def source(self):
        result = self.fixture.execute()
        destination = self.base / 'library'
        exported = export_library(self.fixture.root, result['trials'][0]['id'], destination)
        return destination, exported

    def test_export_records_exact_checked_scope_and_all_discovery_cost(self):
        destination, exported = self.source()
        self.assertEqual(exported['facts'], 1)
        manifest = read_json(destination / 'library.json')
        fact = manifest['facts'][0]
        self.assertEqual(fact['statement']['scope'], read_json(self.fixture.inputs / 'spider-obligations.json')['root'])
        self.assertEqual(fact['assumptions'], [])
        self.assertEqual(fact['dependencies'], [])
        self.assertEqual(manifest['discovery_usage']['cost_usd']['total'], 0.1)
        self.assertTrue((destination / fact['artifact']).is_file())

    def test_library_is_an_explicit_frozen_per_arm_input(self):
        library, _ = self.source()
        spec = copy.deepcopy(self.fixture.spec)
        spec['name'] = 'downstream'
        spec['schema_version'] = 2
        off = spec['arms'][0]
        off['id'] = 'library-off'
        on = copy.deepcopy(off)
        on['id'] = 'library-on'
        spec['arms'].append(on)
        spec['controls'] = dict(isolation='declared', read_paths=[], admission_budget=None, faults=[],
                                library=dict(inputs=str(library), arms=['library-on']))
        # Same wrapper in both arms measures only whether the input treatment is present.
        script = self.base / 'treatment.py'
        script.write_text('''import json, sys
from pathlib import Path
request = json.loads(Path(sys.argv[1]).read_text())
visible = (Path(request['inputs']) / 'proofgraph-library' / 'library.json').exists()
(Path(request['artifacts']) / 'visibility.json').write_text(json.dumps({'visible':visible}))
''')
        for arm in spec['arms']:
            arm['command'] = self.fixture.command([str(script), '{request}'])
        root = self.base / 'downstream'
        freeze(spec, root)
        (library / 'library.json').write_text('changed source after freezing')
        result = run(root)
        self.assertEqual(len(result['paired_comparisons']), 1)
        for row in result['trials']:
            visible = read_json(root / 'trials' / row['id'] / 'artifacts' / '000' / 'visibility.json')['visible']
            self.assertEqual(visible, row['arm'] == 'library-on')
            self.assertEqual(row['library_treatment'], visible)
        self.assertEqual(result, report(root))

    def test_changed_proof_cannot_be_exported(self):
        result = self.fixture.execute()
        trial = result['trials'][0]['id']
        artifact = self.fixture.root / 'trials' / trial / 'artifacts' / '000' / 'root.json'
        artifact.write_text('{}')
        with self.assertRaises(ExperimentError):
            export_library(self.fixture.root, trial, self.base / 'library')

    def test_native_library_root_contains_the_frozen_library_bytes(self):
        import base64
        import io
        import zipfile
        from proofgraph_research.experiment_library import add_library
        from proofgraph_research.experiment_spec import materialize
        library, _ = self.source()
        spec = copy.deepcopy(self.fixture.spec)
        spec.update(name='native-treatment', schema_version=2)
        spec['knowledge']['network'] = 'open'
        off = spec['arms'][0]
        off.update(id='off', adapter='adaptive-single', model='gpt-6.1-sol',
                   command=self.fixture.command([str(self.fixture.producer), 'native']))
        on = copy.deepcopy(off)
        on['id'] = 'on'
        spec['arms'].append(on)
        spec['controls'] = dict(isolation='declared', read_paths=[], admission_budget=None, faults=[],
                                library=dict(inputs=str(library), arms=['on']))
        root = self.base / 'native-treatment'
        frozen = freeze(spec, root)['spec']
        task = frozen['tasks'][0]
        inputs = self.base / 'native-inputs'
        materialize(root, task, inputs)
        effective = add_library(root, frozen['controls'], frozen['arms'][1], inputs, task)
        text = (inputs / effective['problem']).read_text()
        encoded = text.split('<proofgraph-library>\n')[1].split('\n</proofgraph-library>')[0]
        with zipfile.ZipFile(io.BytesIO(base64.b64decode(encoded))) as archive:
            self.assertEqual(archive.read('proofgraph-library/library.json'), (library / 'library.json').read_bytes())
        self.assertNotEqual(effective['problem'], task['problem'])

    def test_false_library_fact_is_rejected_before_treatment_freeze(self):
        from proofgraph_research.experiment_library import validate_finite_library
        library, _ = self.source()
        manifest = read_json(library / 'library.json')
        manifest['facts'][0]['statement']['scope']['arm_lengths'][-1] = 3
        (library / 'library.json').write_bytes(fixtures.canonical_json_bytes(manifest))
        with self.assertRaises(ValueError):
            validate_finite_library(library)
