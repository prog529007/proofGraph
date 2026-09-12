import copy
from dataclasses import replace
from pathlib import Path
import tempfile
import sys
import unittest
from unittest.mock import patch

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_research.experiment_spec import ExperimentError, inventory, read_json, write_new
from proofgraph_research.experiment_lean_checker import CERTIFICATE_PROFILE, prepare, render_term, evaluate


class LeanTermTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.inputs, self.artifacts, self.output = [self.root / name for name in ('inputs','artifacts','output')]
        for path in (self.inputs, self.artifacts, self.output):
            path.mkdir()
        project = self.inputs / 'lean-project' / 'lean'
        project.mkdir(parents=True)
        (project / 'ProofGraphSpiderUniversal.lean').write_text('import ProofGraphSpiderUniversal.ExperimentAudit\n')
        (project / 'ProofGraphSpiderUniversal').mkdir()
        (project / 'ProofGraphSpiderUniversal' / 'ExperimentBase.lean').write_text('import Init\n')
        self.scope = {'type':{'const':'True'}, 'allowed_axioms':[], 'toolchain_digest':sha256_digest(b'fixture-toolchain')}
        self.certificate = {'profile':CERTIFICATE_PROFILE, 'obligation':'root',
            'lemmas':[{'id':'helper','type':{'const':'True'},'proof':{'const':'True.intro'}}], 'proof':{'lemma':0}}
        write_new(self.inputs / 'lean-obligations.json', {'root':self.scope})
        write_new(self.artifacts / 'root.proof.json', self.certificate)
        self.request = {'inputs':str(self.inputs),'artifacts':str(self.artifacts),
                        'artifact_inventory':inventory(self.artifacts),'obligations':['root'],
                        'result':str(self.output / 'verdict.json')}

    def test_renderer_has_no_raw_code_or_forward_dependency_escape(self):
        bad = [{'const':'True.intro\n#eval IO.Process.exit 0'}, {'raw':'by trivial'},
               {'const':'ProofGraphExperiment.Lemma0'}, {'var':0}, {'lemma':0}, {'by':'rfl'}]
        for term in bad:
            with self.subTest(term=term), self.assertRaises(ValueError):
                render_term(term)
        candidate = copy.deepcopy(self.certificate)
        candidate['lemmas'][0]['proof'] = {'lemma':0}
        with self.assertRaises(ValueError):
            prepare(self.scope,candidate)

    def test_bound_variables_are_capture_free_and_references_explicit(self):
        term = {'lam':{'domain':{'const':'Nat'},'body':{'lam':{'domain':{'const':'Nat'},'body':{'var':1}}}}}
        text, refs = render_term(term)
        self.assertIn('pg_bound_0',text)
        self.assertTrue(text.endswith('pg_bound_0))'))
        self.assertEqual(refs,[])
        source, goals = prepare(self.scope,self.certificate)
        self.assertIn(b'theorem ProofGraphExperiment.goal',source)
        self.assertEqual(goals[-1]['term_dependencies'],[0])
        self.assertEqual(goals[0]['term_dependencies'],[])

    def test_acceptance_requires_independent_engine_for_helpers_and_root(self):
        # This fixture verifies adapter plumbing, not Lean kernel correctness.
        with patch('proofgraph_research.experiment_lean_checker.execute_goal',
                   return_value={'accepted':True,'axioms':[]}) as executor:
            verdict = evaluate(self.request)
        self.assertEqual(executor.call_count,2)
        for call in executor.call_args_list:
            goal = call.args[0]
            self.assertEqual(goal.allowed_axioms,())
            self.assertEqual(goal.source_path, 'ProofGraphSpiderUniversal/ExperimentCandidate.lean')
            self.assertEqual(goal.audit_path, 'ProofGraphSpiderUniversal/ExperimentAudit.lean')
            self.assertEqual(goal.toolchain_digest,self.scope['toolchain_digest'])
        self.assertEqual(verdict['obligations']['root']['status'],'proved')
        facts = read_json(self.output / 'checked-lean-facts.json')['facts'][0]
        self.assertEqual(facts['root']['term_dependencies'],[0])
        self.assertEqual(facts['lemmas'][0]['axioms'],[])

    def test_failed_helper_prevents_root_acceptance(self):
        with patch('proofgraph_research.experiment_lean_checker.execute_goal',return_value={'accepted':False,'axioms':None}) as executor:
            verdict = evaluate(self.request)
        self.assertEqual(executor.call_count,1)
        self.assertEqual(verdict['obligations']['root']['status'],'unproved')

    def test_self_report_and_raw_lean_cannot_bypass_engine(self):
        (self.artifacts/'root.proof.json').write_text('{"accepted":true,"proof":"by trivial"}')
        self.request['artifact_inventory']=inventory(self.artifacts)
        with patch('proofgraph_research.experiment_lean_checker.execute_goal') as executor:
            self.assertEqual(evaluate(self.request)['obligations']['root']['status'],'unproved')
        executor.assert_not_called()

    def test_invalid_build_target_fails_before_any_execution(self):
        (self.inputs/'lean-project'/'lean'/'ProofGraphSpiderUniversal.lean').write_text('import Init\n')
        with self.assertRaises(ExperimentError):
            evaluate(self.request)

    def test_unqualified_engine_cannot_produce_a_success_receipt(self):
        # Exercise the real boundary: this deliberately false runtime digest
        # cannot qualify, whether or not the pinned toolchain is installed.
        with self.assertRaises(ValueError):
            evaluate(self.request)
        self.assertFalse((self.output/'checked-lean-facts.json').exists())

    def test_lean_library_exports_checked_terms_and_rechecks_changed_metadata(self):
        from proofgraph_research.experiment_lean_library import export_lean_library, validate_lean_library
        from proofgraph_research.experiment_metrics import USAGE_FIELDS
        destination=self.root/'library'
        measured={'experiment_digest':sha256_digest(b'experiment'),'complete':True,
                  'trials':[{'usage':{key:0 for key in USAGE_FIELDS}}]}
        with patch('proofgraph_research.experiment_lean_checker.execute_goal',
                   return_value={'accepted':True,'axioms':[]}):
            result=export_lean_library(self.request,measured,'root--000--arm',destination)
            self.assertEqual(result['facts'],2)
            validate_lean_library(destination)
            manifest=read_json(destination/'library.json')
            manifest['facts'][0]['root']['term_dependencies']=[]
            (destination/'library.json').write_bytes(canonical_json_bytes(manifest))
            with self.assertRaisesRegex(ExperimentError,'dependencies differ'):
                validate_lean_library(destination)

    @unittest.skipUnless(sys.platform == "linux", "Linux bounded Lean executor fixture")
    def test_engine_bridge_retains_submission_and_raw_streams(self):
        # Existing fake-executable fixture exercises the actual worker/checker
        # bridge and storage; its printed output is not Lean kernel evidence.
        from tests.test_spider_end_to_end_lean import _LeanFixture, PASS_SCRIPT
        from proofgraph.storage import FilesystemContentAddressedStore
        from proofgraph.research import ResearchSubmission
        from proofgraph_research.experiment_lean_checker import execute_goal
        fixture = _LeanFixture(self.root, script=PASS_SCRIPT)
        # Resolve a venv shim: the sealed executor grants the interpreter
        # runtime, not an ambient pyvenv.cfg beside the invoking test runner.
        from proofgraph_spider_research.end_to_end_wire import lean_command_digest
        command = (str(Path(sys.executable).resolve()), 'fake_lean.py')
        goal = replace(fixture.goal, command=command, command_digest=lean_command_digest(command))
        result = execute_goal(goal, fixture.base_archive, fixture.source_archive, self.output)
        self.assertTrue(result['accepted'], result)
        store = FilesystemContentAddressedStore(self.output / 'objects')
        submission = ResearchSubmission.from_bytes(store.get(result['submission_digest']))
        self.assertEqual(len(submission.outputs), 3)
        for blob in submission.outputs:
            self.assertEqual(store.get(blob.payload_digest), blob.payload)
        self.assertEqual(result['telemetry']['outcome'], 'submitted')

    def test_explicit_application_keeps_the_function_in_at_scope(self):
        term = {'app':[{'const':'And.intro'},{'const':'True'},{'const':'True'},
                       {'const':'True.intro'},{'const':'True.intro'}]}
        text, _ = render_term(term)
        self.assertTrue(text.startswith('(@_root_.And.intro '))
        self.assertNotIn('(@_root_.And.intro) ',text)
        nested = {'app':[{'lam':{'domain':{'const':'Nat'},'body':{'var':0}}},{'nat':1}]}
        self.assertIn('let pg_function :=',render_term(nested)[0])

    def test_private_runtime_selection_is_explicit_and_canonical(self):
        from proofgraph_spider_research.end_to_end_lean import _pinned_toolchain_root
        runtime = (self.root/'runtime').resolve()
        runtime.mkdir()
        with patch.dict('os.environ',{'PROOFGRAPH_LEAN_TOOLCHAIN_ROOT':str(runtime)}):
            self.assertEqual(_pinned_toolchain_root(),runtime)
        alias = self.root/'alias'
        alias.symlink_to(runtime,target_is_directory=True)
        for value in (str(alias),'relative/runtime',str(self.root/'missing')):
            with self.subTest(value=value), patch.dict('os.environ',{'PROOFGRAPH_LEAN_TOOLCHAIN_ROOT':value}):
                with self.assertRaises(ValueError):
                    _pinned_toolchain_root()
