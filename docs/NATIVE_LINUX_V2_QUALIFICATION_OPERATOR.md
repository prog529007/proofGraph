# Experimental native Linux V2 qualification operator

Status: authority-inert evidence tooling on `dev/framework-performance`.
Running this workflow does not issue a verifier qualification, review a
deployment, approve or activate a verifier, alter a trust allowlist, upgrade a
claim, or write the research journal.

## Required inputs

The live operator in
`proofgraph.verification_native_linux_operator_v2` accepts one canonical
`NativeLinuxQualificationRequestV2`. The request explicitly binds:

- a persisted `OperationalQualificationCorpusInputArchiveV2`, including its
  archive and corpus identities;
- a persisted `NativePreControlRuntimeClosureReviewV2`, including its exact
  independently reviewed candidate identity;
- every critical-file role, absolute path, and content digest;
- checker and probe aliases, candidate domain-component identities, and the
  profile identity;
- every persistent executor root, a private persistent qualification root
  beneath one of them, and a distinct initial publication directory outside
  every executor root; and
- the defined implementation source-set digest expected to produce the
  retained evidence.

The runtime-closure review must already exist. The operator never calls
`review_native_pre_control_runtime_closure_v2` and therefore cannot turn its
own file observations into a closure conclusion. A reviewer must base that
record on a declarative image closure or package-dependency closure and retain
the digest-identified external evidence before the live run is requested.
The review stores those digests, not the evidence bytes or storage locators,
and the six-file operator publication does not copy that external evidence.
Custody and reviewer authentication therefore remain separate operational
requirements.

`write_native_runtime_closure_review_v2` can exclusively persist an
already-created review record as a private mode-`0400` file. It does not call
the review constructor or make the external conclusion it stores.

`create_native_linux_qualification_request_v2` is only a mechanical request
builder. It validates the canonical review record and corpus archive and copies
their identities; it does not inspect the external evidence named by the
review, discover a closure, select a corpus, or make a reviewer conclusion.

## Commands

Use the exact installed ProofGraph package with isolated Python startup and
provide normalized absolute paths. The package also installs the equivalent
`proofgraph-native-linux-qualification-v2` console command.

```console
python3.14 -I -m proofgraph.verification_native_linux_operator_cli_v2 \
  create-request \
  --runtime-closure-review /secure/review/native-runtime-closure-v2.json \
  --corpus-input-archive /secure/corpus/production-corpus-input-v2.json \
  --qualification-root /srv/proofgraph/execution/qualification \
  --publication-directory /secure/evidence/native-linux-run-0001 \
  --request-output /secure/operator/native-linux-request-v2.json

python3.14 -I -m proofgraph.verification_native_linux_operator_cli_v2 \
  preflight /secure/operator/native-linux-request-v2.json

python3.14 -I -m proofgraph.verification_native_linux_operator_cli_v2 \
  run /secure/operator/native-linux-request-v2.json

python3.14 -I -m proofgraph.verification_native_linux_operator_cli_v2 \
  verify-output /secure/evidence/native-linux-run-0001
```

The repository-local
`tools/run_native_linux_verifier_qualification_v2.py` launcher is retained for
locked-checkout development. It is not the production installation boundary.

`create-request` safely reads the two pre-existing persisted records, fully
reviews the corpus closure, validates the closure-review record and its exact
candidate binding, mechanically binds their identities and the supplied roots,
and exclusively writes one mode-`0400` canonical request. It does not validate
the semantics of the closure review's separately retained external evidence,
capture a candidate, run qualification, or make a reviewer conclusion.

`preflight` reconstructs the executor from the reviewed candidate, imports and
reviews the persisted corpus, rechecks the private roots, recaptures the live
candidate, and requires exact equality with the independently reviewed
candidate. It performs no qualification execution and creates no output.

`run` repeats that preflight and then:

1. creates the previously absent publication directory as mode `0700`;
2. retains mode-`0400` copies of the request, closure review, corpus input
   archive, and recaptured candidate;
3. runs the existing native Linux operational and baseline qualification
   harnesses under the explicit persistent roots;
4. persists, rereads, imports, semantically/structurally replays, and rechecks
   the qualification archive against the exact candidate;
5. recaptures the candidate and rereads both external inputs after the run;
6. writes the content-addressed output manifest last as the sole positive
   completion record, durably syncs the directory, and reviews the completed
   package through one pinned directory snapshot.

A failed run may leave its private publication directory for diagnosis, but it
cannot contain a successfully published manifest unless all earlier members
were already durable. The operator never overwrites or resumes a publication
directory; after a failure, preserve that directory for diagnosis and create a
new request naming a new publication path.
A completed directory has exactly:

```text
candidate.json
manifest.json
operational-corpus-input-v2.json
qualification.tar
request.json
runtime-closure-review.json
```

`verify-output` pins one private directory snapshot, requires that exact
inventory, rehashes every member with role-specific size bounds, reparses the
request/review/candidate, imports the corpus, replays the qualification archive,
and checks every manifest-to-evidence binding. The content-addressed package may
be relocated after publication; the request's publication path records where
the producer initially wrote it, not where a reviewer must retain it.

The manifest explicitly labels its recapture and reread facts as producer
assertions, while the retained request defines the manifest as the completion
record. It also binds the operator's defined implementation source-set digest.
An offline replay can validate the retained bytes and their internal consistency;
it does not require the reviewer's current checkout to match that historical
producer digest. It also cannot prove which process ran, when operations
occurred, or that the selected storage is nonvolatile. Those claims require
separately retained producer source plus reviewed host, operator, storage, and
lifecycle attestation. This verification is evidence review only; a separate
trusted reviewer and authority workflow remain necessary before any verifier
can authorize claim upgrades.

## Deliberate remaining external gates

This module makes durable, exclusive publication possible at an
operator-selected path, but cannot establish that the selected filesystem is
persistent storage. It also does not provide the production inputs. An operator
still needs:

- one frozen Linux host/runtime/toolchain deployment;
- a real production validator registry, policy, and operational corpus input
  archive rather than the synthetic CI corpus;
- retained declarative runtime-closure evidence and an independent closure
  review bound to the exact candidate;
- reviewed nonvolatile storage plus host/operator implementation attestation;
  and
- separate deployment review, qualification issuance, approval, activation,
  rollback-independent authority state, lifecycle/recovery evidence, and
  operational monitoring.

Portable CI exercises the complete publication and replay path with only the
three Linux-live seams mocked. The Linux live lanes still exercise the
lower-level qualification harness, not this complete wrapper, because the
repository does not contain an independently reviewed production closure basis.
CI must not fabricate that conclusion merely to make the wrapper run live.

Do not treat a successful operator manifest as any of those external decisions.

## Filesystem prerequisites

Execution roots, the qualification directory, and a completed publication
must be current-user-owned mode-`0700` directories. The qualification
directory must already exist, be a strict descendant of an execution root, and
be empty before and after the run. Closure, corpus, and request files are exact
mode-`0400`, single-link regular files under trusted, non-shared-writable
parents with no symlinked path component. The publication parent must be
current-user-owned and non-shared-writable, the publication path must not yet
exist, and all external-input and publication paths must be outside every
execution root.
