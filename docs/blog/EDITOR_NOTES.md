# ProofGraph blog editorial notes

These are review and release notes, not part of the article. No publication,
deployment, live campaign intervention, or change to benchmark source was made
to prepare this draft.

## Files and preview

- `proofgraph-worklog.md` is the authoritative article source.
- `index.html` is generated from it; do not edit the HTML by hand.
- `theme.css` contains the standalone presentation.
- `assets/research-graph.svg` is an original schematic, not a campaign screenshot.
- `examples/cuboctahedron.py` reproduces the article's finite calculation with no
  dependencies. Run `python3 -B docs/blog/examples/cuboctahedron.py`.

From the repository root:

```sh
python3 -B docs/blog/render.py
```

The operator environment already has the optional Markdown renderer. Elsewhere,
install `docs/blog/requirements.txt` in a separate environment; this dependency
is not part of ProofGraph's execution or benchmark requirements.

Open `docs/blog/index.html` directly. To preview over an SSH port forward, serve
only this directory, on a separate loopback port:

```sh
python3 -m http.server 8790 --bind 127.0.0.1 --directory docs/blog
```

Port 8790 is an example; verify it is free. Do not reuse any live campaign UI
port, expose the repository root, or serve private run directories.

## Format and eventual hosting

Recommendation: publish the static article using GitHub Pages, retaining Markdown
and the renderer with the project. It needs no application server, external
fonts, analytics, JavaScript, or model access. A project Pages site can publish
the article directory as a build artifact; no deployment workflow or Pages
setting has been created or enabled here.

The draft has a visible review banner and `noindex, nofollow`. Only remove draft
status after the checks below. A private review Page, if available, is a review
copy rather than the source of truth; reconcile edits into the Markdown before
rebuilding or releasing.

The unauthenticated GitHub repository URL returned 404 when checked on
October 5. That can indicate a private repository or unavailable public path.
Resolve public source access, the final URL, authorship, and licensing before
publication. Current `main` source links should become immutable release links
where a claim depends on an exact implementation revision.

## Benchmark placeholders

Every numeric cell in the illustrative benchmark table begins `MOCK`. The
numbers were invented at the author's request and are not measurements.
There are no hypothetical wins presented as completed results elsewhere in
the article.

Before publication, replace the entire table and its surrounding discussion
with actual retained evidence and mathematical review. Do not simply swap
numbers into an otherwise unchanged success narrative. In particular:

- State each problem's exact target, initial inputs, known literature, source
  freeze, model profile, arm definitions, stopping conditions and interventions.
- Report actual durations and resource/usage coverage. A truncated arm is not
  a 24-hour completed comparison.
- Keep the serial control's checkpointed native ProofGraph sessions explicit;
  it is not a raw uninterrupted Codex conversation.
- Describe four workers versus one as deadline-matched, not inference-matched.
- Grade distinct claims and their assumptions, not packet counts. Deduplicate
  mathematical results before counting reusable lemmas or certificates.
- Define the proposed mathematical-review metrics before using their numbers.
  The current draft table is a layout, not a frozen automatic grading rubric.
- Keep finite computational replay, Lean acceptance, informal review, novelty
  assessment and full-target certification in separate categories.
- Do not imply multi-host scaling from the current local-fleet EC2 experiments.

The October 5 Stahl task-limit and evidence-cap failures are actual operational
observations. They are separate from the fictional table, not replacements for
a valid mathematical comparison. The article does not claim that those limits
have already been fixed.

## Source record

Implementation review used `docs/ARCHITECTURE.md`, the local/network runbooks,
`docs/PROOF_EXPERIMENTS.md`, and the adaptive packet, scheduler, checkpoint,
deadline and network runtime/store modules. The checkout was `main` at
`bcf84df7a694fcaafb5f5468c34dde4fe26699a2`, with pre-existing Wegner preparation
work still uncommitted. This is not a new framework freeze or a claim that all
Wegner files have already been upstreamed.

The origin paper and the twelve-colour baseline were read directly:

- <https://arxiv.org/abs/2608.06440>
- <https://arxiv.org/abs/2204.05791>

The public writing references were read for structure and pacing, not copied:

- <https://siboehm.com/articles/22/CUDA-MMM>
- <https://cudaforfun.substack.com/p/outperforming-cublas-on-h100-a-worklog>
- <https://patel-shivam.github.io/papers/latency-routing/>

The Wegner examples came from completed declared research outputs, not raw
model streams. Root-private evidence remains outside the publication directory.
The formula-audit report has digest
`sha256:210d432bba18aef16d0003b8d62b1c89a9db532d973048712d660f37864a13f4`
and packet
`sha256:b1edb71ba8a4307647b095c5a9529ecb95e84d112c40dcde48d903b149e7c5b9`.
The boundary-repair verifier's readable report has digest
`sha256:dad92a2cb16b3ee04654d8192c449b1c8c061e9259259740348f99b2e243e03a`.
The causal packet chain is:

```text
counterexample  sha256:9ee6be821e2253b0ee8c01060e45fa2a02b089c83c33ad99b7c64b8dddddeab4
verification    sha256:3b20a2c503f58b16654f7f4d3e4403c94d9f780db83cf5fb34ff9a75be4ffbb1
repair          sha256:63ef885a40a615fa5d7811f91747246182b90fc41b63803c1cb946c41ca3eaff
repair review   sha256:566514032c84c5c26367848e998bb60233079dde702156d552fb5cc056d48418
```

These records are research findings, not independently accepted universal
theorems. The small cuboctahedron calculation was also independently reproduced
with the article's dependency-free code, at all twelve vertices. Do not export
the full content-addressed run store to obtain a screenshot or witness package:
it can contain private raw streams. If the larger boundary example is retained
for publication, prepare a selected, reviewed witness package and replay it
outside the generating worker.

## Final review before release

- Confirm author names, byline and the intended first-person project history.
- Refresh mathematical status and literature attribution; distinguish known
  lemmas, repaired claims, genuinely new results and conjectural suggestions.
- Have a human review the ambient hypotheses of the Wegner reductions and the
  finite obstruction's precise scope. Keep the direct counting example even
  if the longer boundary story changes during review.
- Replace placeholders with complete experiment findings, including unfavorable
  outcomes and resource failures. Add uncertainty and repetitions when available.
- Include a selected read-only explorer screenshot only after checking it for
  private identifiers, credentials, raw streams and misleading status labels.
- Verify all public links and the release revision. Public evidence packages
  should be selected and reviewed, never copies of operator backups.
- Rebuild the HTML and inspect desktop/mobile layout. Check its diagram, tables,
  code blocks, anchors and source link after the final edits.
- Remove draft banners and indexing restrictions only in an explicitly approved
  public release. No publication or Git push is included in this drafting task.
