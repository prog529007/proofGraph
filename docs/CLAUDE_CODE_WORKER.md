# Claude Code as a research client

Select a `claude-*` model profile to run the native Claude Code client. Claude
and Codex workers use the same research graph, workspace and output formats,
checkpoint transfer, and mathematical checks. Each client applies its own
sandbox to model-launched commands.

`claude-opus-5-5-xhigh` is the default Claude profile. See
`proofgraph-adaptive --help` for supported model and reasoning profiles. The
selected client, model, and effort are part of the execution identity. A
continuation within the same campaign uses that identity. Network coordinators
can route work to the approved profiles for a deployment.

## Sign in and select the client

Install Claude Code with its native installer so `claude` resolves to one
versioned single-file executable, and sign in once interactively. The worker
accepts the qualified client version **2.1.280**. The launcher
reuses the existing sign-in the way it reuses Codex's `auth.json`: it reads
the file-backed `.credentials.json` under `$CLAUDE_CONFIG_DIR` or `~/.claude`,
or `--claude-home`. On a Mac whose sign-in lives in the Keychain, the launcher
exports the `Claude Code-credentials` item once per attempt instead. A
runner-owned `credentials.json` in the same directory, holding `{"kind":
"api_key"|"oauth_token", "secret": "..."}`, takes precedence and is delivered
through the matching environment variable; use it for a Console API key or a
`claude setup-token` token when no interactive sign-in exists on the worker.

```sh
claude --version
test -r "${CLAUDE_CONFIG_DIR:-$HOME/.claude}/.credentials.json"
PYTHONPATH=src python3 -B -m proofgraph_research.adaptive_local \
  --run-root "$PWD/runtime/claude-preflight-unused" \
  --model-profile claude-opus-5-5-xhigh --preflight-only
```

Use the [local launch example](RUNNING_PROOFGRAPH.md#pick-a-problem-and-launch)
with the same model profile to start a campaign. `--claude` selects an explicit
native executable. Network workers pass the same options through
`proofgraph-network worker`; the exported execution declaration then carries
`model_client`, `model`, and `model_effort`, and coordinators route Claude and
Codex workers as distinct profiles. Experiment arms declare
`"model": "claude-opus-5-5"` together with
`["--model-profile", "claude-opus-5-5-xhigh"]`. The native model gateway
speaks the OpenAI Responses protocol and supports Codex profiles only.

Concurrent Claude workers must not share one sign-in: a refresh by one worker
rotates the refresh token and leaves the others' copies unable to
authenticate. `--claude-auth-pool /private/pool` mirrors `--codex-auth-pool`.
Each `slot-NN` directory holds its own file-backed `.credentials.json`, made
by a separate interactive sign-in (`CLAUDE_CONFIG_DIR=/private/pool/slot-00
claude`, then `/login`); pool and slot directories must be private and owned
by the runner, and the launcher requires one slot per concurrent worker and
rejects slots that share a refresh token. Each attempt leases one slot
exclusively, copies that slot's sign-in into its private configuration
directory, and writes a refreshed sign-in back to the slot it leased. The pool
is denied to model commands and file tools by the sandbox settings and is
never mounted into the Linux namespace. A pooled slot is never resolved
through the macOS Keychain; check that the file exists after signing in. The
pool flag of the other client is refused, as is a pool combined with the model
gateway. Slots signed in to one account share that account's usage limits; a
pool isolates refresh, it does not add capacity unless the slots belong to
different accounts.

Billing follows the credential: a subscription sign-in is charged to that
subscription and reports token counts, while an API key reports an exact
client-side cost estimate in the retained `result` event. Linux workers also
need `bwrap` and `socat` on the command PATH exposed to the worker for the
client's own sandbox; `/usr/bin` is exposed when the declared Python lives
there, otherwise add `--runtime-root`.

### Linux host setup

Claude Code runs its command sandbox inside ProofGraph's Bubblewrap namespace.
On Ubuntu 24.04 and later, configure the host's AppArmor profile for `bwrap`.
The distribution's `bwrap-userns-restrict` profile would otherwise confine
`bwrap` again on reboot. Run these commands as root on the worker host.

```sh
mkdir -p /etc/apparmor.d/disable
ln -sf /etc/apparmor.d/bwrap-userns-restrict /etc/apparmor.d/disable/
apparmor_parser -R /etc/apparmor.d/bwrap-userns-restrict 2>/dev/null || true
cat > /etc/apparmor.d/bwrap <<'PROFILE'
abi <abi/4.0>,
include <tunables/global>
profile bwrap /usr/bin/bwrap flags=(unconfined) {
  userns,
  include if exists <local/bwrap>
}
PROFILE
apparmor_parser -r /etc/apparmor.d/bwrap
```

The `nested-sandbox` preflight checks that the nested namespace starts before
any model call. Keep the host's other AppArmor settings in place.

## Execution and containment semantics

Each attempt runs `claude -p` with the prompt on stdin, `stream-json` output,
an inline `--json-schema` for the final manifest, `--no-session-persistence`,
an empty `--setting-sources` list, `--strict-mcp-config`,
`--disable-slash-commands`, and a private `CLAUDE_CONFIG_DIR` below scratch.
Bare mode is not used: it would drop the same host sources, but it also
refuses the client's stored sign-in. The private configuration directory holds
the copied sign-in and whatever the client writes during the attempt; model
commands and file tools cannot read it, and it is erased with scratch. If the
client refreshed an expiring OAuth pair in that copy, the runner writes the
refreshed pair back to the source file only when the source still holds the
bytes copied at launch, so the operator's own sessions keep working; a source
that changed meanwhile is left alone. A Keychain sign-in is not written back.
The preflight probes that start the client on a copied sign-in apply the same
write-back, so a refresh during qualification cannot strand the source.

The runner-owned `--settings` document mirrors the named Codex permission
profiles. Claude Code's built-in Bash sandbox is enabled with
`failIfUnavailable`, without the unsandboxed retry, and in auto-allow mode.
Sandboxed commands may write only the workspace; `control/` and `inputs/` are
frozen; `raw/`, the client state directory, and the Darwin monitor receipt are
unreadable; declared runtime roots are readable and never writable; command
network follows the explicit network bit as an allowlist of `[]` or `["*"]`.
The client never grants sockets to sandboxed commands: under `["*"]` it
publishes an authenticated HTTP proxy in the command environment and relays
HTTP and HTTPS through it to any host, loopback included, while a direct
connection fails with `EPERM`; under `[]` the proxy refuses every request.
Tools that speak HTTP through the proxy environment (`curl`, `git` over
HTTPS, `urllib`) work under the open profile; raw TCP does not.
The file tools receive the same paths through `permissions.deny` rules,
`blockReadsOutsideWorkingDirectories`, and the declared roots as
`additionalDirectories`. Only `Read(path)` and `Edit(path)` deny rules take
part in the client's file permission checks (`Edit` covers every editing
tool, `Read` covers `Glob` and `Grep`), so those are the only forms written.
The permission mode is `acceptEdits` with allow
rules for exactly the research tools and `--permission-prompts none`;
`bypassPermissions` is never used because the client refuses it for root, and
the Linux launcher runs as root; `disableBypassPermissionsMode` carries its
documented string value `"disable"`. The client validates the `--settings`
document against its schema and, on any violation, drops the whole document
without a message, sandbox included, so the settings are exercised by the
live preflight rather than trusted. Hooks, user and project settings, MCP
servers, plugins, skills, and slash commands are absent. Nothing outside the
scratch tree is read as context, so a scratch root must not sit below a
directory holding a `CLAUDE.md`.

Research tools are `Bash`, `Edit`, `Write`, `Read`, `Glob`, and `Grep`, plus
`WebSearch` and `WebFetch` under the open network profile; they are counted
against the node's tool budget under the `claude.*` tool identifiers, and web
tools are counted as network requests. Any other tool the client emits
(subagents, skills, MCP, task tracking) fails the attempt as an unknown tool.
The final manifest arrives as the terminal `result` event's structured output;
the runner writes it to `raw/last-message.json`, and the same inventory and
byte-identity checks as for Codex follow. Token usage is folded from the
result event, including thinking tokens, and the estimated dollar cost stays in
the retained raw events. An overloaded terminal result (HTTP 529) is the only
transient failure eligible for the bounded same-node retry; every other error
is final. `--max-budget-usd` remains available as a client-enforced dollar
ceiling per attempt.

The Linux outer boundary is unchanged: the outer bubblewrap namespace mounts
only the declared runtime roots, the scratch tree, and a private state tmpfs,
and the systemd scope enforces memory and task limits. The client's own Linux
sandbox nests inside that namespace. Two host conditions govern that
nesting. Ubuntu 24.04 and later restrict unprivileged user namespaces through
AppArmor (`kernel.apparmor_restrict_unprivileged_userns = 1`), which the
outer namespace inherits, so the nested client sandbox cannot start until the
host carries the AppArmor profile for `bwrap` that the client documentation
prescribes and has the distribution's own `bwrap-userns-restrict` profile
disabled, since that one loads after it at boot and re-confines `bwrap`
([Linux host setup](#linux-host-setup)). Without this setup, the preflight
reports a failure at `nested-sandbox`.
Inside the outer namespace the nested sandbox cannot mount a fresh `/proc`
either, so under the bubblewrap boundary the settings always select the
client's weaker nested mode, which binds the outer namespace's `/proc`
instead; the outer namespace remains the containment boundary. The Linux
preflight starts a nested namespace of the same shape inside the outer one,
as phase `nested-sandbox` of the compiler canary, so both conditions are
checked without a model call. macOS keeps the sampled resource watchdog and the client-applied
Seatbelt policy, exactly as for Codex; no outer sandbox is applied to either
client on macOS. One difference remains on macOS: the Codex profile grants
`:minimal` read plus declared roots, whereas the Claude sandbox leaves the host
readable except denied paths. The worker denies the operator home directory
and re-opens the workspace and declared roots inside it. A denied region also
hides the symbolic links inside it: Homebrew records install names through
its `opt/<formula>` links, and the declared Python cannot load its libraries
through a link the sandbox cannot follow, although the resolved files sit in
declared roots. The launcher therefore collects, for the Claude client only,
the first symbolic-link component of every non-system install name the
declared executables load (`link_roots` in the preflight report and the
worker identity) and re-opens each link by its unresolved path, read-only.
On Linux the outer namespace exposes only declared roots to either client.

## Preflight and qualification status

The Codex preflight is model-free because `codex sandbox` applies the named
policy to a local probe. Claude Code applies its sandbox only around the
commands a model turn launches, so there is no model-free probe of the
sandbox itself. The Claude preflight checks, without a model call, that the
client version is one of `CLAUDE_QUALIFIED_VERSIONS`, that the required
flags exist, that the credential resolves, and that the client accepts the
runner's settings document: the client is started once with the campaign
argv against an unreachable API endpoint with retries disabled, and the
debug log must show the permission rules being applied, which a rejected
document never produces. A client version outside the qualified set is
refused on both platforms; only `--claude-live-preflight` admits it, which
is how a newer client is qualified before it is added to the set.
`--claude-live-preflight` additionally runs the same
command probe through one bounded real turn per network profile, at effort
`low`, four turns, and `--max-budget-usd 1.00`; the preflight report states
whether that happened in `claude_sandbox_live_qualified`. The probe is
materialized as a workspace script with its arguments embedded, because the
client's permission layer denies a Bash command whose text names a denied
path before the sandbox runs it, and only the sandbox boundary is under test.
Its network step follows the client's semantics: a direct loopback connection
must fail under both profiles, and a request relayed through the published
proxy to the preflight listener must succeed under `open` and fail under
`disabled`.

Portable tests cover configuration, settings, argv, event folding, manifest
materialization, tool and network accounting, capacity classification, live
progress, profile selection, execution-profile and network declarations,
sign-in copy and write-back, and a fake end-to-end macOS campaign. They use a
stand-in client and never call a model. The installed client's version, flags,
and credential are qualified on this Mac without a model call.

On this macOS 13.5 Apple Silicon host the live preflight qualified both
network profiles with Claude Code 2.1.278 and again with 2.1.280, the
pinned version; with 2.1.278 a single-node calibration
campaign at `claude-opus-5-low` on a known-result target settled with a
`valid_candidate` verdict in 189 s, 30 client turns, 29 tool calls (18 Bash,
4 Read, 6 Write, 1 Edit), 1.13 M cached and 56 uncached input tokens, 13.9 k
output tokens, an estimated 1.70 USD under the subscription sign-in, and a
718 MB peak. An earlier attempt on both hosts appeared to succeed while the
settings document was silently rejected (a boolean where the schema takes
`"disable"`) and no command sandbox was applied; the live preflight caught
it, and the settings acceptance probe now runs in every preflight.
Write-back against a real token refresh has not been exercised by a campaign
and cannot be forced safely: a refresh rotates the refresh token
server-side, so a copy refreshed on purpose invalidates the operator's own
sign-in. It will be observed when a long campaign crosses a natural expiry.
For the same reason two hosts sharing one file-backed sign-in cannot run
concurrently: a refresh on one host leaves the other host's copy unable to
authenticate.
On the Ubuntu 24.04 aarch64 Lima VM with the AppArmor profile above and
the weaker nested mode, the same calibration settled with a
`valid_candidate` verdict in 123 s, 22 turns, 20 tool calls (14 Bash, 2 Read,
1 Grep, 3 Write), 590 k cached input tokens, 10.8 k output tokens, an
estimated 0.90 USD, and a 260 MB peak, with no nested-sandbox failure in the
retained events. On an Ubuntu 26.04 x86-64 KVM guest provisioned with
`tools/provision_linux_worker.sh` (16 vCPU, 64 GiB, Claude Code 2.1.280,
Codex 0.153.4), the `linux-x86_64` preflight passed for both clients and the
same calibration settled with a `valid_candidate` verdict for each: Codex at
`gpt-5.6-sol-low` in 358 s with 9 tool calls and a 182 MB peak; Claude at
`claude-opus-5-low` in 177 s, 24 turns, 22 tool calls (13 Bash, 2 Read, 5
Write, 2 Edit), 653 k cached input tokens, 13.2 k output tokens, an estimated
1.09 USD, a 250 MB peak, and no sandbox violation in the retained events.
Worker identities change with this release for both clients because the
shared boundary source changed; finish running campaigns before upgrading.
