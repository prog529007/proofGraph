import copy
import os
from pathlib import Path
import sys
import tempfile
import unittest

from proofgraph.canonical import sha256_digest
from proofgraph_research.experiment_process import supervise
from proofgraph_research.experiment_spec import inventory
from proofgraph_research.experiment_transfer import transfer_metrics, recovery_metrics
from proofgraph_research.experiment_metrics import process_metrics


class TransferTests(unittest.TestCase):
    def setUp(self):
        self.helper = {'type_ast':{'const':'True'},'proof_ast':{'const':'True.intro'},'axioms':[], 'term_dependencies':[]}
        self.source = {'obligation':'discovery','lemmas':[], 'root':self.helper}
        self.target = {'obligation':'downstream','lemmas':[self.helper],
                       'root':{'type_ast':{'app':[{'const':'And'},{'const':'True'},{'const':'True'}]},
                               'proof_ast':{'app':[{'const':'And.intro'},{'const':'True'},{'const':'True'},{'lemma':0},{'lemma':0}]},
                               'axioms':[],'term_dependencies':[0]}}
        self.library = {'profile':'proofgraph.research.checked-lean-term-library/1','facts':[self.source]}
        self.scopes = {'downstream':{'toolchain_digest':sha256_digest(b'lean')}}
        self.library_scopes = {'discovery':self.scopes['downstream']}

    def measure(self,target=None,project=None):
        return transfer_metrics([target or self.target],self.scopes,project or {'project':'same'},self.library,self.library_scopes,{'project':'same'})

    def test_new_root_requires_reachable_checked_library_helper(self):
        result = self.measure()
        self.assertEqual(result['new_roots_with_library_dependencies'],1)
        self.assertEqual(result['roots'][0]['library_helpers_reachable'],1)

    def test_unused_copy_does_not_count_as_transfer(self):
        target = copy.deepcopy(self.target)
        target['root']['term_dependencies'] = []
        target['root']['proof_ast'] = {'const':'some_other_proof'}
        result = self.measure(target)
        self.assertEqual(result['new_roots_with_library_dependencies'],0)
        self.assertEqual(result['roots'][0]['library_helpers_copied'],1)
        self.assertEqual(result['roots'][0]['unused_helpers'],1)

    def test_exact_reproof_and_changed_environment_are_not_transfer(self):
        target = copy.deepcopy(self.target)
        target['root'].update(type_ast={'const':'True'},proof_ast={'lemma':0})
        self.assertEqual(self.measure(target)['new_roots_with_library_dependencies'],0)
        self.assertEqual(self.measure(project={'project':'different'})['roots'][0]['library_helpers_copied'],0)

    def test_transitive_dependencies_count_once(self):
        target = copy.deepcopy(self.target)
        target['lemmas'].append({'type_ast':{'const':'True'},'proof_ast':{'lemma':0},'axioms':[],'term_dependencies':[0]})
        target['root'].update(proof_ast={'lemma':1},term_dependencies=[1])
        result = self.measure(target)['roots'][0]
        self.assertEqual(result['reachable_helpers'],2)
        self.assertEqual(result['library_helpers_reachable'],1)

    def test_changed_or_unchecked_artifacts_do_not_supply_recovery_evidence(self):
        process = {'events':[{'kind':'fault_kill','instance':0,'elapsed_ms':10}],
                   'artifact_observations':[{'artifact':'000/proof.json','digest':sha256_digest(b'old'),'elapsed_ms':1}]}
        verdict = {'obligations':{'root':{'status':'proved','artifacts':['000/proof.json']}}}
        result = recovery_metrics(process,verdict,{'000/proof.json':{'digest':sha256_digest(b'new')}})
        self.assertIsNone(result['first_observed_later_checked_candidate_ms'])
        self.assertEqual(result['faults'][0]['retained_checked_artifacts_observed_before_fault'],0)
        self.assertIsNone(result['faults'][0]['restart_ms'])

    def test_planned_resume_preserves_state_and_original_deadline(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = root/'output'
            output.mkdir()
            script = root/'producer.py'
            script.write_text('import sys,time\nfrom pathlib import Path\np=Path(sys.argv[1])\n'
                'if len(sys.argv)==2:\n (p/"checkpoint").write_text("saved")\n (p/"before.json").write_text("before")\n time.sleep(10)\n'
                'else:\n assert (p/"checkpoint").read_text()=="saved"\n (p/"after.json").write_text("after")\n time.sleep(10)\n')
            argv = [sys.executable,str(script),str(output)]
            result = supervise([{'argv':argv,'resume_argv':argv+['--resume'],'env':dict(os.environ),'cwd':root,'output':output}],
                1500,100_000,faults=[{'instance':0,'after_ms':700,'restart':True}],candidate_files=['before.json','after.json'])
            self.assertEqual(result['status'],'timeout')
            self.assertLess(result['elapsed_ms'],2200)
            self.assertEqual(sum(e['kind']=='process_restarted' for e in result['events']),1)
            entries = {'000/'+name:value for name,value in inventory(output).items()}
            verdict = {'obligations':{'root':{'status':'proved','artifacts':['000/before.json','000/after.json']}}}
            facts = recovery_metrics(result,verdict,entries)['faults'][0]
            self.assertEqual(facts['retained_checked_artifacts_observed_before_fault'],1)
            self.assertEqual(facts['new_checked_artifacts_observed_after_restart'],1)
            self.assertEqual(process_metrics(result)['peak_processes'],1)

    def test_output_sampling_tolerates_removed_temporary_directories_only(self):
        from unittest.mock import patch
        from proofgraph_research.experiment_process import tree_size
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            def removed(path, *, followlinks, onerror):
                onerror(FileNotFoundError('nested temporary tree removed'))
                yield str(root), [], []
            with patch('proofgraph_research.experiment_process.os.walk',removed):
                self.assertEqual(tree_size(root),0)
            def denied(path, *, followlinks, onerror):
                onerror(PermissionError('unreadable evidence'))
                yield str(root), [], []
            with patch('proofgraph_research.experiment_process.os.walk',denied):
                with self.assertRaises(PermissionError):
                    tree_size(root)
