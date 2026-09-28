"""Replayable finite checked-fact libraries and explicit input treatments.

A finite certificate has an exact statement and no lemma premises. General
Lean lemma extraction must additionally validate statements, axioms and kernel
dependencies; accepted campaign packets are never converted to lemmas here.
"""
from pathlib import Path
import base64
import io
import zipfile

from proofgraph.canonical import canonical_json_bytes, sha256_digest

from .experiment_spec import ExperimentError, inventory, load, read_json, regular_bytes, write_new


def export_library(root, trial_id, destination):
    from .experiment_runner import evidence_inventory, report, replay
    from .experiment_metrics import USAGE_FIELDS, aggregate
    from .experiment_spider_checker import evaluate as spider_check
    from .experiment_cubic_checker import evaluate as cubic_check

    root = Path(root).resolve(strict=True)
    measured = report(root)
    row = next((row for row in measured['trials'] if row['id'] == trial_id), None)
    if row is None or row['status'] != 'completed':
        raise ExperimentError('library requires a completed source trial')
    if not replay(root, trial_id)['agrees']:
        raise ExperimentError('source checker replay disagreed')
    request = read_json(root / 'trials' / trial_id / 'check' / 'request.json')
    inputs = Path(request['inputs'])
    record = load(root)
    task = next(task for task in record['spec']['tasks'] if task['id'] == row['task'])
    if inventory(inputs) != task['inputs'] or evidence_inventory(Path(request['artifacts']), record['spec']) != row['artifact_inventory']:
        raise ExperimentError('source checker inputs or evidence changed')
    if (inputs / 'lean-obligations.json').is_file():
        from .experiment_lean_library import export_lean_library
        return export_lean_library(request, measured, trial_id, destination)
    domains = [(name, kind, checker) for name, kind, checker in (
        ('spider-obligations.json', 'finite-graceful-labeling', spider_check),
        ('cubic-obligations.json', 'finite-cubic-three-decomposition', cubic_check))
        if (inputs / name).is_file()]
    if len(domains) != 1:
        raise ExperimentError('library export currently requires one exact finite Spider or Cubic domain')
    name, kind, checker = domains[0]
    scopes = read_json(inputs / name)
    checked = checker(request)  # Recheck semantics, even if the source used another checker.
    facts, files = [], {}
    for key, result in checked['obligations'].items():
        if result['status'] != 'proved':
            continue
        source = result['artifacts'][0]
        payload = regular_bytes(Path(request['artifacts']) / source)
        if sha256_digest(payload) != request['artifact_inventory'][source]['digest']:
            raise ExperimentError('source evidence changed while exporting')
        target = f'certificates/{key}.json'
        files[target] = payload
        facts.append({'id': key, 'statement': {'kind': kind, 'scope': scopes[key]},
                      'assumptions': [], 'dependencies': [], 'artifact': target,
                      'artifact_digest': sha256_digest(payload)})
    if not facts:
        raise ExperimentError('no independently checked finite facts to export')
    manifest = {'profile': 'proofgraph.research.checked-finite-library/1', 'authority_effect': 'none',
                'source_experiment': measured['experiment_digest'], 'source_trial': trial_id,
                'discovery_usage': {key: aggregate([trial.get('usage', {}).get(key) for trial in measured['trials']])
                                    for key in USAGE_FIELDS},
                'discovery_planned_trials': len(measured['trials']), 'discovery_complete': measured['complete'], 'facts': facts}
    destination = Path(destination)
    destination.mkdir(mode=0o700)
    (destination / 'certificates').mkdir(mode=0o700)
    for name, payload in files.items():
        (destination / name).write_bytes(payload)
    write_new(destination / 'library.json', manifest)
    return {'library': str(destination), 'facts': len(facts), 'inventory': inventory(destination)}


def add_library(root, controls, arm, inputs, task):
    """Materialize a frozen treatment, with a derived root for native adapters."""
    from .experiment_spec import materialize

    library = controls.get('library')
    if library is None or arm['id'] not in library['arms']:
        return task
    destination = inputs / 'proofgraph-library'
    materialize(root, {'inputs': library['inputs']}, destination)
    if not arm['adapter'].startswith('adaptive'):
        return task
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
        for name, entry in sorted(library['inputs'].items()):
            info = zipfile.ZipInfo('proofgraph-library/' + name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o100400 << 16
            archive.writestr(info, regular_bytes(destination / name))
    name = 'proofgraph-experiment-library-task.md'
    if (inputs / name).exists():
        raise ExperimentError('reserved library task name already exists')
    payload = (regular_bytes(inputs / task['problem']).decode() +
               '\n\nThis arm receives the following frozen checked-fact library. '
               'Decode and extract the base64 ZIP as for the initial files; its manifest records exact finite scopes.\n'
               '<proofgraph-library>\n' + base64.b64encode(buffer.getvalue()).decode() +
               '\n</proofgraph-library>\n').encode()
    if len(payload) > 8 * 1024 * 1024:
        raise ExperimentError('library treatment exceeds native root input limit')
    (inputs / name).write_bytes(payload)
    (inputs / name).chmod(0o400)
    return {**task, 'problem': name}


def validate_finite_library(directory):
    """Validate the exported library's semantic facts before freezing treatment."""
    from .experiment_spec import exact, integer, relative
    from .experiment_metrics import USAGE_FIELDS
    from proofgraph.canonical import validate_digest
    from proofgraph_spiders.models import SixArmSpiderInstance, GracefulLabelingCertificate
    from proofgraph_spiders.graceful import verify_graceful_labeling
    from proofgraph_spiders.independent import verify_graceful_labeling_independent
    from proofgraph_graphs.models import SimpleGraph
    from proofgraph_cubic3dc.models import ThreeDecompositionCertificate
    from proofgraph_cubic3dc.predicates import verify_three_decomposition
    from proofgraph_cubic3dc.independent import verify_three_decomposition_independent
    import math

    directory = Path(directory)
    path = directory / 'library.json'
    if not path.exists():
        return  # Arbitrary supplied context is allowed, with no checked-library claim.
    manifest = read_json(path)
    lean_library = type(manifest) is dict and manifest.get('profile') == 'proofgraph.research.checked-lean-term-library/1'
    exact(manifest, 'profile authority_effect source_experiment source_trial discovery_usage discovery_planned_trials discovery_complete facts', 'finite library')
    if (not lean_library and manifest['profile'] != 'proofgraph.research.checked-finite-library/1') or manifest['authority_effect'] != 'none':
        raise ExperimentError('unsupported finite library profile')
    validate_digest(manifest['source_experiment'])
    if type(manifest['source_trial']) is not str or type(manifest['discovery_complete']) is not bool:
        raise ExperimentError('invalid library provenance')
    integer(manifest['discovery_planned_trials'], 1, 4096, 'discovery trial count')
    exact(manifest['discovery_usage'], ' '.join(USAGE_FIELDS), 'discovery usage')
    for key, item in manifest['discovery_usage'].items():
        exact(item, 'total known_subtotal measured expected', 'discovery measurement')
        if item['expected'] != manifest['discovery_planned_trials']:
            raise ExperimentError('discovery denominator differs')
        integer(item['measured'], 0, item['expected'], 'measured discovery trials')
        for value in (item['total'], item['known_subtotal']):
            if value is not None and (type(value) not in (int, float) or not math.isfinite(value) or value < 0):
                raise ExperimentError('invalid discovery usage')
        if item['measured'] < item['expected'] and item['total'] is not None:
            raise ExperimentError('incomplete discovery usage cannot have a total')
        if item['measured'] == item['expected'] and (item['total'] is None or item['total'] != item['known_subtotal']):
            raise ExperimentError('complete discovery totals disagree')
    if lean_library:
        from .experiment_lean_library import validate_lean_library
        validate_lean_library(directory)
        return
    if type(manifest['facts']) is not list or not 1 <= len(manifest['facts']) <= 256:
        raise ExperimentError('invalid checked fact list')
    seen = set()
    for fact in manifest['facts']:
        exact(fact, 'id statement assumptions dependencies artifact artifact_digest', 'checked fact')
        if type(fact['id']) is not str or fact['id'] in seen:
            raise ExperimentError('duplicate or invalid fact ID')
        seen.add(fact['id'])
        if fact['assumptions'] != [] or fact['dependencies'] != []:
            raise ExperimentError('finite certificates cannot import unverified premises')
        exact(fact['statement'], 'kind scope', 'finite statement')
        payload = regular_bytes(directory / relative(fact['artifact']))
        if sha256_digest(payload) != fact['artifact_digest']:
            raise ExperimentError('library certificate hash differs')
        kind, scope = fact['statement']['kind'], fact['statement']['scope']
        if kind == 'finite-graceful-labeling':
            instance = SixArmSpiderInstance.from_dict(scope)
            certificate = GracefulLabelingCertificate.from_bytes(payload)
            valid = verify_graceful_labeling(instance, certificate) and verify_graceful_labeling_independent(instance, certificate)
        elif kind == 'finite-cubic-three-decomposition':
            graph = SimpleGraph.from_dict(scope)
            certificate = ThreeDecompositionCertificate.from_bytes(payload)
            valid = verify_three_decomposition(graph, certificate) and verify_three_decomposition_independent(graph, certificate)
        else:
            raise ExperimentError('unsupported checked statement kind')
        if not valid:
            raise ExperimentError('library certificate does not prove its exact statement')
