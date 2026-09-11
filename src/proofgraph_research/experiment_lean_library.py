"""Export and independently recheck self-contained Lean term libraries."""
from pathlib import Path
import tempfile

from proofgraph.canonical import sha256_digest
from .experiment_spec import ExperimentError, inventory, read_json, regular_bytes, write_new
from .experiment_lean_checker import evaluate

PROFILE = 'proofgraph.research.checked-lean-term-library/1'


def semantic_facts(facts):
    # Volatile receipt paths are not mathematical dependency identities.
    def without_path(fact):
        return {key: value for key, value in fact.items() if key != 'receipt'}

    return [{**item, 'lemmas': [without_path(lemma) for lemma in item['lemmas']],
             'root': without_path(item['root'])} for item in facts]


def copy_files(source, destination, entries):
    destination.mkdir(mode=0o700)
    for name, entry in entries.items():
        path = destination / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        payload = regular_bytes(source / name)
        if sha256_digest(payload) != entry['digest']:
            raise ExperimentError('Lean library source changed during copy')
        path.write_bytes(payload)
        path.chmod(0o500 if entry['executable'] else 0o400)


def export_lean_library(request, measured, trial_id, destination):
    from .experiment_metrics import USAGE_FIELDS, aggregate
    destination = Path(destination)
    with tempfile.TemporaryDirectory(prefix='proofgraph-lean-library-') as temporary:
        result_path = Path(temporary) / 'verdict.json'
        checked = evaluate({**request, 'result': str(result_path)})
        facts = read_json(result_path.parent / 'checked-lean-facts.json')['facts']
        if not facts:
            raise ExperimentError('no independently checked Lean terms to export')
        references = {name for result in checked['obligations'].values() for name in result['artifacts']}
        inputs = Path(request['inputs'])
        destination.mkdir(mode=0o700)
        context = destination / 'context'
        context.mkdir(mode=0o700)
        copy_files(inputs / 'lean-project', context / 'lean-project', inventory(inputs / 'lean-project'))
        scopes = read_json(inputs / 'lean-obligations.json')
        write_new(context / 'lean-obligations.json', {item['obligation']: scopes[item['obligation']] for item in facts})
        copy_files(Path(request['artifacts']), destination / 'certificates',
                   {name: request['artifact_inventory'][name] for name in sorted(references)})
        manifest = {'profile': PROFILE, 'authority_effect': 'none',
                    'source_experiment': measured['experiment_digest'], 'source_trial': trial_id,
                    'discovery_usage': {key: aggregate([trial.get('usage', {}).get(key) for trial in measured['trials']])
                                        for key in USAGE_FIELDS},
                    'discovery_planned_trials': len(measured['trials']), 'discovery_complete': measured['complete'],
                    'facts': semantic_facts(facts)}
        write_new(destination / 'library.json', manifest)
    return {'library': str(destination), 'facts': sum(len(item['lemmas']) + 1 for item in facts),
            'inventory': inventory(destination)}


def validate_lean_library(directory):
    directory = Path(directory)
    manifest = read_json(directory / 'library.json')
    scopes = read_json(directory / 'context' / 'lean-obligations.json')
    if type(manifest) is not dict or manifest.get('profile') != PROFILE or manifest.get('authority_effect') != 'none':
        raise ExperimentError('invalid Lean term library profile')
    with tempfile.TemporaryDirectory(prefix='proofgraph-lean-library-check-') as temporary:
        request = {'inputs': str(directory / 'context'), 'artifacts': str(directory / 'certificates'),
                   'artifact_inventory': inventory(directory / 'certificates'), 'obligations': list(scopes),
                   'result': str(Path(temporary) / 'verdict.json')}
        checked = evaluate(request)
        facts = read_json(Path(temporary) / 'checked-lean-facts.json')['facts']
        if any(item['status'] != 'proved' for item in checked['obligations'].values()) or not facts:
            raise ExperimentError('Lean library did not independently replay')
        if semantic_facts(facts) != manifest['facts']:
            raise ExperimentError('Lean library statements, premises or term dependencies differ from replay')
