"""Explicit checked-term transfer and observed fault/restart measurements.

These compare syntactic proof terms in the same frozen Lean environment, not
semantic equivalence or worldwide novelty. Observation times are upper bounds.
"""
from proofgraph.canonical import canonical_json_bytes, sha256_digest


def identities(item, context):
    prior, result = [], []
    def resolve(term):
        if isinstance(term, dict):
            if set(term) == {'lemma'}:
                return {'checked_helper':prior[term['lemma']]}
            return {key:resolve(value) for key,value in term.items()}
        if isinstance(term, list):
            return [resolve(value) for value in term]
        return term
    for fact in [*item['lemmas'], item['root']]:
        statement = sha256_digest(canonical_json_bytes([context,resolve(fact['type_ast'])]))
        proof = sha256_digest(canonical_json_bytes([statement,resolve(fact['proof_ast']),fact['axioms']]))
        result.append((statement,proof))
        prior.append(proof)
    return result


def transfer_metrics(facts, scopes, project, library=None, library_scopes=None, library_project=None):
    known_proofs, known_statements = set(), set()
    def context(environment, scope):
        return [environment,scope['toolchain_digest']]
    supported = library is not None and library.get('profile') == 'proofgraph.research.checked-lean-term-library/1'
    if supported:
        for item in library['facts']:
            for statement,proof in identities(item,context(library_project,library_scopes[item['obligation']])):
                known_statements.add(statement)
                known_proofs.add(proof)
    roots = []
    for item in facts:
        ids = identities(item,context(project,scopes[item['obligation']]))
        reachable = set()
        pending = list(item['root']['term_dependencies'])
        while pending:
            index = pending.pop()
            if index not in reachable:
                reachable.add(index)
                pending.extend(item['lemmas'][index]['term_dependencies'])
        matches = {index for index,(_,proof) in enumerate(ids[:-1]) if proof in known_proofs}
        used = matches & reachable
        fresh = ids[-1][0] not in known_statements
        roots.append({'obligation':item['obligation'],'checked_helpers':len(item['lemmas']),
            'reachable_helpers':len(reachable),'unused_helpers':len(item['lemmas'])-len(reachable),
            'library_helpers_copied':len(matches),'library_helpers_reachable':len(used),
            'root_statement_absent_from_library':fresh if supported else None,
            'new_root_with_library_dependency':bool(fresh and used),
            'duplicate_helper_terms':len(ids[:-1])-len(set(ids[:-1]))})
    return {'profile':'proofgraph.research.checked-term-transfer/1','roots':roots,
            'new_roots_with_library_dependencies':sum(row['new_root_with_library_dependency'] for row in roots),
            'semantics':'exact checked term identities and transitive explicit references in the same frozen environment; no minimal dependency or novelty claim'}


def recovery_metrics(process, verdict, artifact_inventory):
    observations = process.get('artifact_observations', [])
    accepted = {name for item in verdict['obligations'].values() if item['status']=='proved' for name in item['artifacts']}
    first = {}
    for observation in observations:
        name = observation['artifact']
        if name in accepted and artifact_inventory[name]['digest'] == observation['digest']:
            first[name] = min(first.get(name,observation['elapsed_ms']),observation['elapsed_ms'])
    faults = []
    for event in process.get('events',[]):
        if event['kind'] != 'fault_kill':
            continue
        restarted = next((item['elapsed_ms'] for item in process['events'] if item['kind']=='process_restarted'
                          and item['instance']==event['instance'] and item['elapsed_ms']>=event['elapsed_ms']),None)
        own = {name:stamp for name,stamp in first.items() if name.startswith(f"{event['instance']:03d}/")}
        progress = [stamp for stamp in own.values() if restarted is not None and stamp>restarted]
        faults.append({'instance':event['instance'],'fault_ms':event['elapsed_ms'],'restart_ms':restarted,
            'restart_delay_ms':None if restarted is None else restarted-event['elapsed_ms'],
            'retained_checked_artifacts_observed_before_fault':sum(stamp<event['elapsed_ms'] for stamp in own.values()),
            'new_checked_artifacts_observed_after_restart':len(progress),
            'first_new_checked_artifact_after_restart_ms':None if not progress else min(progress)-restarted})
    return {'profile':'proofgraph.research.observed-recovery/1','faults':faults,
            'first_observed_later_checked_candidate_ms':min(first.values()) if first else None,
            'observed_checked_artifacts':len(first),'checked_artifacts':len(accepted),
            'semantics':'supervisor observation of exact bytes later accepted at trial end; restart timing is measured, checkpoint use and lost compute are not inferred'}
