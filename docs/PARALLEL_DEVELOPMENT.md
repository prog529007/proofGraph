# Parallel development

Status: coordination contract only. This document is not a semantic approval,
campaign activation, package lock, or ProofGraph authority record. The shared
baseline is the `origin/main` commit that first contains this file; every
feature branch should record that exact merge base in its hand-off or pull
request.

## Shared boundary

- `plan.md` remains the design source of truth. Phase 1 has a narrow true/false
  end-to-end exit, Phase 0 is still incomplete, and Phase 2 is partial.
- The calibration registry contains five cases in four families: R33 level 1,
  the exact `S(2,2,2,2,2,2)` spider level 2, PHP(5,4) level 3, and the generated
  GF(2) positive/negative pair level 4.
- Those four families are technical calibrations. They remain PREAPPROVAL and
  have no real external semantic approval, production activation, or durable
  campaign authority.
- `calibrations/registry.json`, batch reports, and lock-audit reports are
  descriptive and authority-inert. They never replace the manifest -> approval
  -> preflight/policy comparison -> activation -> execution receipt -> validated
  route -> eligible closure chain.
- Canonical JSON, exact SHA-256 identity, strict schemas, fail-closed parsing,
  and separation of semantic-result identity from run provenance are shared
  contracts.

## Wave 1 branch map

| Branch | Owner | Deliverable | Exclusive paths |
| --- | --- | --- | --- |
| `dev/calibration-batch-reporting` | primary branch | Finish the authority-inert repeated-run report over the locked generated-GF(2) pair. Exercise both polarities, stable semantic identity, run-specific provenance, and non-authorizing failure controls. | `src/proofgraph/calibration_batch.py`, `tools/report_generated_gf2_batch.py`, `tests/test_calibration_batch.py`, optionally `tests/test_generated_gf2_batch_report.py` |
| `dev/import-closure-audit` | collaborator branch | Add a read-only audit that computes transitive repository-local Python import closure and compares it with each declared validator/reproducer implementation inventory. Version 1 reports omissions; it does not rewrite locks. | Suggested new files: `src/proofgraph/import_closure_audit.py`, `tools/audit_package_import_closure.py`, `tests/test_import_closure_audit.py`, `docs/LEGACY_LOCK_MIGRATION.md` |
| `dev/integrate-wave-1` | coordinator after both branches | Rebase/merge both tracks and make any shared CI, registry, or status-document changes. | Shared files listed below |

The audit branch should begin with approved C5 and the synthetic fixtures, then
PREAPPROVAL R33. Its output remains diagnostic and non-authorizing. It must not
create successor packages, approvals, or relocks in wave 1.

The current local universal-spider research rounds are deliberately outside
this baseline: several tests depend on ignored retained SQLite/CAS workspaces.
Portable fixture extraction belongs in a later dedicated branch and must not
force-add `runtime/` wholesale.

## Shared and high-conflict files

Neither wave-1 feature branch should edit these integration-owned files:

- `plan.md`, `README.md`, `IMPLEMENTATION_STATUS.md`, and `Makefile`;
- `docs/NEXT_CAMPAIGNS.md` and `docs/CALIBRATION_INTEGRITY.md`;
- `calibrations/registry.json`;
- `src/proofgraph/calibration_registry.py`;
- `tools/check_calibration_registry.py`;
- `tests/test_calibration_registry.py`;
- `src/proofgraph/__init__.py`.

Treat the following authority/core files as serial-only unless both owners
explicitly renegotiate scope:

- `src/proofgraph/canonical.py`, `models.py`, `manifest.py`, `policy.py`;
- `src/proofgraph/runtime.py`, `closure.py`, `campaign.py`, `onboarding.py`;
- `src/proofgraph/result_identity.py`;
- `tools/campaign_runtime_support.py`.

These paths occur in several digest-bound implementation closures. A small edit
can rotate several package identities.

Treat all current package roots and their lockers, runners, validators, offline
verifiers, and domain modules as frozen during wave 1:

- `problems/generated_gf2_campaign_calibration/{positive,negative}`;
- `problems/php54_sat_lrat_campaign_calibration`;
- `problems/ramsey_r33_calibration`;
- `problems/spider_s2x6_discovery_calibration`;
- approved C5 and synthetic package roots.

Do not commit `runtime/**`, `.lake/**`, `__pycache__/**`, temporary workspaces,
test-only approvals, campaign outputs, local solver binaries, or generated
receipts.

## Authority and nonclaim rules

- Reporting and audit code is read-only and authority-inert. Do not register it
  in the runtime typed-record map, persist it as closure evidence, or export it
  from `proofgraph.__init__` in wave 1.
- A reporting adapter may revalidate and observe an already eligible result. It
  may not prepare or run a campaign, mint approval/preflight/activation, issue
  validation or reproduction records, or turn a persisted closure-shaped record
  into eligibility.
- A report schema must be able to represent unsafe experimental behavior and
  derive `assessment.passed=false`; false acceptance must not become
  unreportable.
- Timeout and budget exhaustion remain `unresolved`, never `disproved`.
  Malformed candidates and validator disagreement remain rejected or
  quarantined and non-authorizing.
- Test-only lifecycle records live only in temporary test workspaces and stay
  explicitly labeled test-only.
- Repository withholding and network denial do not establish originality or a
  fully capsulated runtime. Keep `ambient_runtime_content_frozen=false` and
  `originality_claimed=false` until a separately reviewed capsule contract can
  support stronger claims.

## Lock and registry rotation

- Default operation is check-only. Run relevant lockers with `--check`; never
  invoke `--write` merely to make a test green.
- Never hand-edit generated manifests or lock records.
- Approved C5 and synthetic identities are historical. A migration requires a
  new version/path and fresh external semantic approval.
- PREAPPROVAL packages may be relocked only in a dedicated reviewed migration
  branch. That atomic change must include deterministic locker output, package
  changes, registry/checker/test updates, and exact-digest documentation.
  Relocking still does not approve or activate a package.
- Registry declaration changes are serial. Update entry and registry digests,
  the closed checker adapter, tests, and documentation together.
- The integration branch records the complete GF(2) control set in both
  registry entries: malformed candidate, operation-limit exhaustion,
  timeout-after-valid-output, and validator disagreement. This descriptive
  expansion rotates only registry identities; it does not rotate a calibration
  package lock or confer campaign authority.

## Workflow and merge order

1. Fetch the shared baseline and branch from its exact commit.
2. Announce `git diff --name-only origin/main...HEAD` scope before coding.
3. Keep commits single-purpose; avoid drive-by formatting and shared-doc edits.
4. Land `dev/calibration-batch-reporting` first. The collaborator rebases
   `dev/import-closure-audit` on the new main and lands second.
5. Create `dev/integrate-wave-1` for shared registry/CI/roadmap changes and the
   combined regression run.
6. If a branch touches a frozen/shared path, split that change into the
   integration branch. Do not resolve semantic or lock conflicts by choosing
   one side mechanically.

## Test gates

Every branch runs:

```text
git diff --check
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python3 -B \
  tools/check_calibration_registry.py --root . \
  --registry calibrations/registry.json
```

It also runs the read-only historical package checker, its focused
unit/adversarial suite, a no-write repository snapshot check, and an authority
boundary check forbidding approval, activation, campaign execution, lock
writes, closure issuance, and runtime registration. Frozen lockers are retained
as exact provenance bytes; they are not imported or asked to rederive their
host-bound identities under the current framework.

The batch-report branch additionally checks canonical parsing bounds and
duplicate keys, self-digests, swapped case/result rejection, repeated semantic
identity with separately represented provenance, non-authorizing controls,
reportable false acceptance, and the rule that timeout/exhaustion never becomes
`DISPROVED`.

The import-audit branch additionally checks ordinary and relative imports,
cycles, missing core/domain/locker imports, unresolved imports, deterministic
sorted output, path/symlink escape rejection, and zero writes.

The integration branch runs `make calibration-registry`, the historical-byte
and registry suites, the current successor suites, and the applicable
environment-specific checks. Direct historical locker regeneration is only
meaningful in its original bound runtime; host/toolchain mismatch must be
reported explicitly rather than described as package drift or as green.

## Later waves

- Adapt batch reporting to PHP54 controls without changing authority semantics.
- Design import-closed successor versions for one PREAPPROVAL legacy package,
  beginning with R33. Approved-package migration remains serial and human-gated.
- Extract portable, content-addressed fixtures for the held universal-spider
  research rounds; never commit their complete local runtime workspaces.
- Prototype a genuinely content-frozen runtime capsule. Keep the
  `fully_capsuled` classification unavailable until every readable byte and TCB
  boundary is actually bound.

Real semantic approvals, production preflight/activation, changes to closure
authority semantics, Phase 0 historical manifest freezes, and final lock or
registry migrations remain serial human-review gates.
