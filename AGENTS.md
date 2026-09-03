# Experimental branch notice

This checkout is the short-lived `fix/framework-performance-ci-integrity`
branch based on `dev/framework-performance`.  Its parent contains experimental
performance work and an experimental distributed-runtime prototype; this
branch exists only to repair the parent branch's implementation, test, and CI
integrity failures without weakening its fail-closed boundaries.

- Do not treat this branch as ProofGraph mainline or as an approved package.
- Do not base unrelated work on it, relock historical packages against it, or
  merge/push it unless the repository owner explicitly requests that action.
- Work here only when the repository owner explicitly asks for changes to this
  experimental line.  Keep fixes scoped for review back into
  `dev/framework-performance`, never directly into mainline.
- Preserve the single-writer research-journal boundary and the authority-inert
  worker/transport boundary described in
  `docs/EXPERIMENTAL_DISTRIBUTED_RUNTIME.md`.

This notice is branch coordination metadata, not mathematical or execution
authority.
