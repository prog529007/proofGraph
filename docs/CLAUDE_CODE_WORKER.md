# Claude Code as a research client

The research worker can drive Anthropic's Claude Code client instead of the
Codex CLI. Both clients sit behind the same boundary in
`proofgraph_research.codex_worker`: a trusted, unsandboxed client process
contacts its model service, applies its own sandbox to every model-launched
command, and returns a schema-constrained manifest for the regular files it
created below `outputs/`. The scratch tree, prompt contract, deadlines, byte
channels, manifest and inventory checks, retention, checkpoint handoff, packet
checker, journals, comparison presets, and the network runtime are shared.
Selecting a client creates no proof authority and changes no checker.

A model profile selects the client, the model, and the reasoning effort. The
Codex default is `gpt-6-astra-high`; `gpt-5.6-sol-max` selects the earlier
source-pinned model. The Claude default is `claude-fable-5-1-medium`;
`claude-fable-5-1-xhigh` and `claude-opus-5-xhigh` are the other live Claude
profiles. `gpt-5.6-sol-low` and `claude-opus-5-low` exist for deterministic
tests and short calibrations and are never selected by default. Every profile
field is bound into the worker identity, the node execution profile, and the
network execution declaration, so a campaign never mixes clients and a resumed
campaign cannot silently change model or effort.

## Sign in and select the client

Install Claude Code with its native installer so `claude` resolves to one
versioned single-file executable, and sign in once interactively. The worker
requires client **2.1.259** or later for `--permission-prompts`. The launcher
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
  --model-profile claude-fable-5-1-medium --preflight-only
```

Drop `--preflight-only` to start a campaign; `--claude` selects an explicit
native executable. Network workers pass the same options through
`proofgraph-network worker`; the exported execution declaration then carries
`model_client`, `model`, and `model_effort`, and coordinators route Claude and
Codex workers as distinct profiles. Experiment arms declare
`"model": "claude-fable-5-1"` together with
`["--model-profile", "claude-fable-5-1-medium"]`. The native model gateway
speaks the OpenAI Responses protocol and supports Codex profiles only.

Billing follows the credential: a subscription sign-in is charged to that
subscription and reports token counts, while an API key reports an exact
client-side cost estimate in the retained `result` event. Linux workers also
need `bwrap` and `socat` on the command PATH exposed to the worker for the
client's own sandbox; `/usr/bin` is exposed when the declared Python lives
there, otherwise add `--runtime-root`.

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

The runner-owned `--settings` document mirrors the named Codex permission
profiles. Claude Code's built-in Bash sandbox is enabled with
`failIfUnavailable`, without the unsandboxed retry, and in auto-allow mode.
Sandboxed commands may write only the workspace; `control/` and `inputs/` are
frozen; `raw/`, the client state directory, and the Darwin monitor receipt are
unreadable; declared runtime roots are readable and never writable; command
network follows the explicit network bit as an allowlist of `[]` or `["*"]`.
The file tools receive the same paths through `permissions.deny` rules,
`blockReadsOutsideWorkingDirectories`, and the declared roots as
`additionalDirectories`. The permission mode is `acceptEdits` with allow
rules for exactly the research tools and `--permission-prompts none`;
`bypassPermissions` is never used because the client refuses it for root, and
the Linux launcher runs as root. Hooks, user and project settings, MCP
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
sandbox nests inside that namespace; where the nested namespace cannot mount a
fresh `/proc`, `--claude-nested-sandbox` selects the client's weaker nested
mode. macOS keeps the sampled resource watchdog and the client-applied
Seatbelt policy, exactly as for Codex; no outer sandbox is applied to either
client on macOS. One difference remains on macOS: the Codex profile grants
`:minimal` read plus declared roots, whereas the Claude sandbox leaves the host
readable except denied paths. The worker denies the operator home directory
and re-opens the workspace and declared roots inside it. On Linux the outer
namespace exposes only declared roots to either client.

## Preflight and qualification status

The Codex preflight is model-free because `codex sandbox` applies the named
policy to a local probe. Claude Code applies its sandbox only around the
commands a model turn launches, so there is no model-free probe. The Claude
preflight checks the client version, the required flags, and the credential
without a model call. `--claude-live-preflight` additionally runs the same
command probe through one bounded real turn per network profile, at effort
`low`, four turns, and `--max-budget-usd 1.00`; the preflight report states
whether that happened in `claude_sandbox_live_qualified`.

Portable tests cover configuration, settings, argv, event folding, manifest
materialization, tool and network accounting, capacity classification, live
progress, profile selection, execution-profile and network declarations,
sign-in copy and write-back, and a fake end-to-end macOS campaign. They use a
stand-in client and never call a model. The installed client's version, flags,
and credential are qualified on this Mac without a model call.

No live Claude Code campaign has been qualified on any host. The `["*"]`
allowlist semantics, the nested Linux sandbox, the macOS read policy above,
model availability under the subscription, and write-back against a real
token refresh all remain to be established by `--preflight-only
--claude-live-preflight` on the target host followed by a short real
calibration. Worker identities change with this release for both clients
because the shared boundary source changed; finish running campaigns before
upgrading.
