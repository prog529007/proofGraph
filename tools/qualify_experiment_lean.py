#!/usr/bin/env python3
"""Qualify structured experiment proofs with the pinned real Lean kernel; no models."""
import argparse
import os
import shutil
import sys
from pathlib import Path
import subprocess

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_research.experiment_spec import inventory, read_json, write_new
from proofgraph_research.experiment_lean_checker import CERTIFICATE_PROFILE, evaluate
from proofgraph_research.experiment_lean_library import export_lean_library, validate_lean_library
from proofgraph_research.experiment_metrics import USAGE_FIELDS
from proofgraph_spider_research.end_to_end_lean import PINNED_LEAN_PRODUCTION_COMMAND, PINNED_LEAN_TOOLCHAIN, resolved_lean_toolchain_digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--toolchain-root', type=Path, required=True)
    parser.add_argument('--execution-profile', choices=('darwin-arm64', 'darwin-x86_64'))
    parser.add_argument('--transfer-from', type=Path, help='reuse a qualified library for a deterministic frozen transfer calibration')
    parser.add_argument('destination', type=Path)
    args = parser.parse_args()
    runtime = args.toolchain_root.resolve(strict=True)
    os.environ['PROOFGRAPH_LEAN_TOOLCHAIN_ROOT'] = str(runtime)
    if args.execution_profile:
        os.environ['PROOFGRAPH_LEAN_EXECUTION_PROFILE'] = args.execution_profile
    version = subprocess.check_output([str(runtime/'bin/lean'), '--version'], text=True).strip()
    if 'version ' + PINNED_LEAN_TOOLCHAIN.split(':v')[1] + ',' not in version:
        raise ValueError('runtime version differs from pinned Lean')
    digest = resolved_lean_toolchain_digest(PINNED_LEAN_PRODUCTION_COMMAND)
    destination = args.destination.resolve()
    destination.mkdir(mode=0o700)
    if args.transfer_from is not None:
        qualify_transfer(args.transfer_from.resolve(), destination, digest)
        return
    inputs = destination/'inputs'
    project = inputs/'lean-project'
    (project/'lean'/'ProofGraphSpiderUniversal').mkdir(parents=True)
    (project/'lakefile.toml').write_text('name = "ProofGraphSpiderUniversal"\nversion = "0.1.0"\ndefaultTargets = ["ProofGraphSpiderUniversal"]\n\n[[lean_lib]]\nname = "ProofGraphSpiderUniversal"\nsrcDir = "lean"\nmoreLeanArgs = ["-j1", "-s65536"]\n')
    write_new(project/'lake-manifest.json', {'version':'1.2.0','packagesDir':'.lake/packages','packages':[],
        'name':'ProofGraphSpiderUniversal','lakeDir':'.lake','fixedToolchain':False})
    (project/'lean-toolchain').write_text(PINNED_LEAN_TOOLCHAIN+'\n')
    (project/'lean'/'ProofGraphSpiderUniversal.lean').write_text('import ProofGraphSpiderUniversal.ExperimentAudit\n')
    (project/'lean'/'ProofGraphSpiderUniversal'/'ExperimentBase.lean').write_text('import Init\n\naxiom QualificationPremise : True\n')
    scopes = {key: {'type':{'const': 'False' if key == 'wrong-statement' else 'True'},
                   'allowed_axioms':['QualificationPremise'] if key == 'allowed-premise' else [], 'toolchain_digest':digest}
              for key in ('valid', 'wrong-statement', 'forbidden-premise', 'allowed-premise')}
    write_new(inputs/'lean-obligations.json', scopes)
    artifacts = destination/'artifacts'
    artifacts.mkdir()
    for key in scopes:
        certificate = {'profile':CERTIFICATE_PROFILE, 'obligation':key, 'lemmas':[],
                       'proof':{'const':'QualificationPremise' if 'premise' in key else 'True.intro'}}
        if key == 'valid':
            certificate.update(lemmas=[{'id':'helper','type':{'const':'True'},'proof':{'const':'True.intro'}}], proof={'lemma':0})
        write_new(artifacts/(key+'.json'),certificate)
    output = destination/'check'
    output.mkdir()
    request = {'inputs':str(inputs),'artifacts':str(artifacts),'artifact_inventory':inventory(artifacts),
               'obligations':list(scopes),'result':str(output/'verdict.json')}
    verdict = evaluate(request)
    write_new(output/'verdict.json',verdict)
    expected = {'valid':'proved','allowed-premise':'proved','wrong-statement':'unproved','forbidden-premise':'unproved'}
    observed = {key:value['status'] for key,value in verdict['obligations'].items()}
    if observed != expected:
        raise ValueError(f'Lean qualification disagreed: {observed}')
    measured = {'experiment_digest':sha256_digest(canonical_json_bytes(scopes)), 'complete':True,
                'trials':[{'usage':{key:0 for key in USAGE_FIELDS}}]}
    library = destination/'library'
    exported = export_lean_library(request,measured,'qualification',library)
    validate_lean_library(library)
    replay = destination/'replay'
    replay.mkdir()
    replay_verdict = evaluate({**request,'result':str(replay/'verdict.json')})
    assert {key:value['status'] for key,value in replay_verdict['obligations'].items()} == expected
    evidence = {'profile':'proofgraph.research.lean-runtime-qualification/1','authority_effect':'none',
                'version':version,'toolchain_digest':digest,'toolchain_root':str(runtime),
                'verdicts':observed,'replay_agrees':True,'library_replayed':True,'exported_facts':exported['facts'],
                'live_model_calls':0,'file_inventory':inventory(destination)}
    write_new(destination/'qualification.json',evidence)
    print(canonical_json_bytes({key:value for key,value in evidence.items() if key!='file_inventory'}).decode())


def qualify_transfer(source, destination, digest):
    from proofgraph_research.experiment_runner import run, replay
    from proofgraph_research.experiment_spec import freeze
    inputs = destination/'inputs'
    inputs.mkdir()
    shutil.copytree(source/'inputs'/'lean-project',inputs/'lean-project')
    statement = {'app':[{'const':'And'},{'const':'True'},{'const':'True'}]}
    write_new(inputs/'lean-obligations.json', {'downstream':{'type':statement,'allowed_axioms':[],'toolchain_digest':digest}})
    (inputs/'problem.txt').write_text('Prove True and True. Deterministic integration calibration; no novelty claim.\n')
    certificate = {'profile':CERTIFICATE_PROFILE,'obligation':'downstream',
        'lemmas':[{'id':'helper','type':{'const':'True'},'proof':{'const':'True.intro'}}],
        'proof':{'app':[{'const':'And.intro'},{'const':'True'},{'const':'True'},{'lemma':0},{'lemma':0}]}}
    producer = destination/'producer.py'
    producer.write_text('import json,sys\nfrom pathlib import Path\nr=json.loads(Path(sys.argv[1]).read_text())\n'
                       + '(Path(r["artifacts"])/"proof.json").write_bytes('+repr(canonical_json_bytes(certificate))+')\n')
    code = Path(__file__).resolve().parents[1]/'src'
    def command(argv):
        return {'argv':[str(Path(sys.executable).resolve()),'-B',*argv],
                'bindings':[str(code/'proofgraph_research'),str(code/'proofgraph_spider_research'),str(code/'proofgraph')],
                'env':{'PYTHONPATH':str(code),'PROOFGRAPH_LEAN_TOOLCHAIN_ROOT':os.environ['PROOFGRAPH_LEAN_TOOLCHAIN_ROOT'],
                       **({'PROOFGRAPH_LEAN_EXECUTION_PROFILE':os.environ['PROOFGRAPH_LEAN_EXECUTION_PROFILE']}
                          if 'PROOFGRAPH_LEAN_EXECUTION_PROFILE' in os.environ else {})},'inherit_env':[]}
    spec = {'schema_version':2,'name':'lean-transfer-qualification','comparison':'controlled','repetitions':1,'order_seed':0,
        'budget':{'wall_time_ms':5000,'worker_time_ms':5000,'checker_time_ms':120000,'output_bytes':16*1024*1024},
        'knowledge':{'network':'disabled','runtime_fingerprint':digest,'description':'Fixed proofs for integration qualification only.'},
        'controls':{'isolation':'declared','read_paths':[],'admission_budget':None,'faults':[],
                    'candidate_files':['proof.json'],'library':{'inputs':str(source/'library'),'arms':['library-on']}},
        'tasks':[{'id':'lean','inputs':str(inputs),'problem':'problem.txt','obligations':['downstream'],
                  'checker':command(['-m','proofgraph_research.experiment_lean_checker','{request}']),
                  'lean_project':None,'lean_statement':None}],
        'arms':[{'id':name,'adapter':'command','command':command([str(producer),'{request}']),
                 'model':'deterministic-fixture','workers':1,'node_limit':1,'options':[]} for name in ('library-on','library-off')]}
    root = destination/'experiment'
    freeze(spec,root)
    result = run(root)
    for trial in result['trials']:
        if not trial['success'] or trial['transfer_metrics']['new_roots_with_library_dependencies'] != 1:
            raise ValueError(f'transfer qualification failed: {trial}')
    replayed = replay(root,result['trials'][0]['id'])
    if not replayed['agrees']:
        raise ValueError('transfer replay disagreed')
    write_new(destination/'qualification.json',{'profile':'proofgraph.research.lean-transfer-qualification/1',
        'authority_effect':'none','toolchain_digest':digest,'report':result,'replay':replayed,
        'interpretation':'Both arms deliberately emit the same fixed proof; this tests dependency reporting and treatment isolation, not a causal benefit.',
        'live_model_calls':0})
    print('Frozen Lean transfer calibration and independent replay passed for both arms.')


if __name__ == '__main__':
    main()
