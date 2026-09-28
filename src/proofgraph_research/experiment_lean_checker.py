"""Common exact Lean checker for structured, pure proof terms.

Agents supply term ASTs, never executable Lean commands or audit output. The
trusted renderer and existing sandboxed Lean worker/checker own elaboration,
exact-type checking, axiom policy, and independent replay. This is research
acceptance, not production certification. No model client is used.
"""
from __future__ import annotations

from pathlib import Path
import re
import sys

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.models import ResearchCheckVerdict
from proofgraph_spider_research.end_to_end_wire import LeanGoal, LeanCheckObservation, lean_command_digest
from proofgraph_spider_research.end_to_end_lean import (
    PINNED_LEAN_PRODUCTION_COMMAND, DeterministicLeanAttemptExecutor,
    build_deterministic_lean_audit_source, build_lean_check_action,
    build_lean_project_archive, build_lean_source_archive,
)
from .experiment_spec import MAX_BYTES, ExperimentError, exact, identifier, integer, read_json, regular_bytes, write_new

CERTIFICATE_PROFILE = 'proofgraph.research.lean-term-certificate/1'
MODULE = 'ProofGraphSpiderUniversal.ExperimentCandidate'
NAMESPACE = 'ProofGraphExperiment'
AUDIT = 'ProofGraphSpiderUniversal.ExperimentAudit'
_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_']*(?:\.[A-Za-z][A-Za-z0-9_']*)*\Z")


def render_term(value, *, available_lemmas=0):
    """Render a bounded core-term AST; there is no raw syntax escape hatch."""
    remaining = 8192
    references = set()

    def visit(term, binders, depth):
        nonlocal remaining
        remaining -= 1
        if depth > 64 or remaining < 0 or type(term) is not dict or len(term) != 1:
            raise ExperimentError('invalid or oversized Lean term AST')
        kind, data = next(iter(term.items()))
        if kind == 'const':
            if type(data) is not str or len(data) > 256 or not _NAME.fullmatch(data) or data.startswith(NAMESPACE + '.'):
                raise ExperimentError('unsafe Lean constant name; use lemma references for generated declarations')
            return f'(@_root_.{data})'
        if kind == 'var':
            integer(data, 0, len(binders) - 1, 'bound variable index')
            return binders[-1-data]
        if kind == 'lemma':
            integer(data, 0, available_lemmas - 1, 'prior lemma index')
            references.add(data)
            return f'(@{NAMESPACE}.Lemma{data})'
        if kind == 'sort':
            integer(data, 0, 64, 'universe level')
            return f'(Sort {data})'
        if kind == 'nat':
            integer(data, 0, 2**63-1, 'natural literal')
            return str(data)
        if kind == 'app':
            if type(data) is not list or not 2 <= len(data) <= 64:
                raise ExperimentError('application needs a function and 1..63 arguments')
            function = visit(data[0], binders, depth+1)
            arguments = ' '.join(visit(item, binders, depth+1) for item in data[1:])
            # Lean's @ must cover the application, not only a parenthesized
            # constant, or its elaborator inserts implicit arguments again.
            if set(data[0]) in ({'const'}, {'lemma'}):
                return '(' + function[1:-1] + ' ' + arguments + ')'
            return f'(let pg_function := {function}; @pg_function {arguments})'
        if kind in {'lam', 'forall'}:
            exact(data, 'domain body', 'binder')
            domain = visit(data['domain'], binders, depth+1)
            name = f'pg_bound_{len(binders)}'
            body = visit(data['body'], (*binders, name), depth+1)
            return f'(fun ({name} : {domain}) => {body})' if kind == 'lam' else f'(forall ({name} : {domain}), {body})'
        raise ExperimentError('unsupported Lean term constructor')

    text = visit(value, (), 0)
    if len(text.encode()) > 512 * 1024:
        raise ExperimentError('rendered Lean term too large')
    return text, sorted(references)


def prepare(scope, certificate):
    exact(scope, 'type allowed_axioms toolchain_digest', 'frozen Lean scope')
    validate_digest(scope['toolchain_digest'])
    if type(scope['allowed_axioms']) is not list or any(type(name) is not str or not _NAME.fullmatch(name) for name in scope['allowed_axioms']):
        raise ExperimentError('invalid Lean axiom policy')
    if scope['allowed_axioms'] != sorted(set(scope['allowed_axioms'])):
        raise ExperimentError('axiom policy must be sorted and unique')
    root_type, _ = render_term(scope['type'])
    exact(certificate, 'profile obligation lemmas proof', 'Lean certificate')
    if certificate['profile'] != CERTIFICATE_PROFILE:
        raise ExperimentError('unsupported Lean certificate')
    identifier(certificate['obligation'])
    if type(certificate['lemmas']) is not list or len(certificate['lemmas']) > 32:
        raise ExperimentError('too many discovered Lean lemmas')
    declarations, goals, seen = [], [], set()
    for index, lemma in enumerate(certificate['lemmas']):
        exact(lemma, 'id type proof', 'discovered lemma')
        identifier(lemma['id'])
        if lemma['id'] in seen:
            raise ExperimentError('duplicate discovered lemma ID')
        seen.add(lemma['id'])
        lemma_type, type_refs = render_term(lemma['type'], available_lemmas=index)
        proof, proof_refs = render_term(lemma['proof'], available_lemmas=index)
        name = f'{NAMESPACE}.Lemma{index}'
        declarations.append(f'theorem {name} : {lemma_type} := {proof}\n')
        goals.append({'id': lemma['id'], 'theorem': name, 'type': lemma_type,
                      'type_ast': lemma['type'], 'proof_ast': lemma['proof'],
                      'term_dependencies': sorted(set(type_refs + proof_refs))})
    proof, references = render_term(certificate['proof'], available_lemmas=len(goals))
    declarations.append(f'theorem {NAMESPACE}.goal : {root_type} := {proof}\n')
    goals.append({'id': certificate['obligation'], 'theorem': f'{NAMESPACE}.goal',
                  'type': root_type, 'type_ast': scope['type'], 'proof_ast': certificate['proof'],
                  'term_dependencies': references})
    return ('import ProofGraphSpiderUniversal.ExperimentBase\n\n' + '\n'.join(declarations)).encode(), goals


def execute_goal(goal, base, sources, destination):
    """Use the existing independent worker/checker pair without substitutions."""
    store = FilesystemContentAddressedStore(destination / 'objects')
    payloads = (goal.to_bytes(), base, sources)
    resolved = {store.put(payload): payload for payload in payloads}
    action = build_lean_check_action(adapter_id='experiment-lean-terms', frontier_digest=goal.task_claim_digest,
                                   goal=goal, max_wall_time_ms=120_000)
    attempt = DeterministicLeanAttemptExecutor(store).execute(action, resolved)
    accepted = attempt.check_result is not None and attempt.check_result.verdict is ResearchCheckVerdict.VALID_CANDIDATE
    observation = None if attempt.submission is None else LeanCheckObservation.from_bytes(attempt.submission.outputs[0].payload)
    result = {'accepted': accepted, 'goal': goal.to_dict(),
              'check_result': None if attempt.check_result is None else attempt.check_result.to_dict(),
              'observation': None if observation is None else observation.to_dict(),
              'axioms': list(observation.reported_axiom_surfaces[0]) if accepted and observation is not None else None}
    result['telemetry'] = attempt.telemetry.to_dict()
    result['submission_digest'] = None
    if attempt.submission is not None:
        result['submission_digest'] = store.put(attempt.submission.to_bytes())
        for blob in attempt.submission.outputs:
            store.put(blob.payload, expected_id=blob.payload_digest)
    write_new(destination / 'receipt.json', result)
    return result


def evaluate(request):
    inputs = Path(request['inputs'])
    scopes = read_json(inputs / 'lean-obligations.json')
    if type(scopes) is not dict or set(scopes) != set(request['obligations']):
        raise ExperimentError('Lean scope IDs differ from frozen obligations')
    project = inputs / 'lean-project'
    # The production target must reach the checker-owned audit, not a candidate build script.
    if regular_bytes(project / 'lean' / 'ProofGraphSpiderUniversal.lean') != f'import {AUDIT}\n'.encode():
        raise ExperimentError('frozen Lean target must import the exact experiment audit module')
    base = build_lean_project_archive(project)
    results = {key: {'status': 'unproved', 'artifacts': []} for key in scopes}
    checked_facts = []
    output = Path(request['result']).parent
    index = 0
    for name in request['artifact_inventory']:
        if request['artifact_inventory'][name]['size'] > MAX_BYTES:
            continue  # Large opaque runtime evidence is not a Lean candidate.
        payload = regular_bytes(Path(request['artifacts']) / name)
        if CERTIFICATE_PROFILE.encode() not in payload:
            continue
        try:
            certificate = read_json(Path(request['artifacts']) / name)
        except (ValueError, UnicodeError):
            continue
        if type(certificate) is not dict or certificate.get('profile') != CERTIFICATE_PROFILE:
            continue
        key = certificate.get('obligation')
        if type(key) is not str or key not in scopes or results[key]['status'] == 'proved':
            continue
        # Malformed candidate terms are negative evidence, not new obligations.
        try:
            source, declarations = prepare(scopes[key], certificate)
        except (ValueError, TypeError, KeyError):
            continue
        accepted, facts = True, []
        for declaration in declarations:
            audit = build_deterministic_lean_audit_source(module_name=MODULE,
                theorem_name=declaration['theorem'], expected_rendered_type=declaration['type'])
            sources = build_lean_source_archive({MODULE.replace('.', '/') + '.lean': source, AUDIT.replace('.', '/') + '.lean': audit})
            goal = LeanGoal(task_claim_digest=sha256_digest(canonical_json_bytes(scopes[key])),
                module_name=MODULE, audit_module_name=AUDIT, theorem_name=declaration['theorem'],
                expected_rendered_type=declaration['type'], source_path=MODULE.replace('.', '/')+'.lean', audit_path=AUDIT.replace('.', '/')+'.lean',
                base_project_payload_digest=sha256_digest(base), source_payload_digest=sha256_digest(sources),
                toolchain_digest=scopes[key]['toolchain_digest'], command=PINNED_LEAN_PRODUCTION_COMMAND,
                command_digest=lean_command_digest(PINNED_LEAN_PRODUCTION_COMMAND),
                allowed_axioms=tuple(scopes[key]['allowed_axioms']))
            destination = output / f'lean-check-{index:04d}'
            destination.mkdir(mode=0o700)
            index += 1
            receipt = execute_goal(goal, base, sources, destination)
            if not receipt['accepted']:
                accepted = False
                break
            facts.append({**declaration, 'axioms': receipt['axioms'], 'artifact': name,
                          'artifact_digest': sha256_digest(payload), 'goal_digest': goal.payload_digest,
                          'receipt': str(destination.relative_to(output) / 'receipt.json')})
        if accepted:
            results[key] = {'status': 'proved', 'artifacts': [name]}
            checked_facts.append({'obligation': key, 'lemmas': facts[:-1], 'root': facts[-1]})
    write_new(output / 'checked-lean-facts.json', {'profile':'proofgraph.research.checked-lean-terms/1',
        'authority_effect':'none', 'facts':checked_facts,
        'dependency_semantics':'explicit constant references in checked pure terms, not a minimized kernel dependency graph'})
    return {'schema_version':1, 'request_digest':sha256_digest(canonical_json_bytes(request)), 'obligations':results}


def main():
    request = read_json(Path(sys.argv[1]))
    write_new(Path(request['result']), evaluate(request))


if __name__ == '__main__':
    main()
