# Claude Code research worker

The research worker can drive Anthropic's Claude Code client instead of the
OpenAI Codex CLI. Both clients sit behind the same boundary in
`proofgraph_research.codex_worker`: a trusted, unsandboxed client process talks
to its model service, applies its own sandbox to every model-launched command,
and returns a schema-constrained manifest for the regular files it created
below `outputs/`. The scratch tree, prompt contract, deadlines, byte channels,
manifest checks, retention, checkpoint handoff, packet checker, journals, and
network runtime are shared. Nothing about the client selection creates proof
authority.

Select the client with a model profile. Codex profiles are `gpt-5.6-sol-max`
(default) and `gpt-6-astra-high`. Claude profiles are `claude-opus-5-xhigh`,
`claude-opus-5-max`, `claude-fable-5-1-xhigh`, `claude-fable-5-1-max`, and
`claude-sonnet-5-high`. The profile fixes the client, the model, and the
reasoning effort; every one of them is bound into the worker identity, the node
execution profile, and the network execution declaration, so a campaign never
mixes clients and a resumed campaign cannot silently change model.

## How the mirror works

| Concern | Codex CLI | Claude Code |
| --- | --- | --- |
| Invocation | `codex exec --ephemeral --json --output-schema … --output-last-message …` | `claude --bare -p --output-format stream-json --json-schema … --settings …` with the prompt on stdin |
| Host context | `--ignore-user-config --ignore-rules --strict-config` | `--bare` (no hooks, plugins, MCP, memory, or `CLAUDE.md`), `--strict-mcp-config`, `--disable-slash-commands` |
| Approval | `approval_policy="never"` | `--permission-mode acceptEdits --permission-prompts none` plus allow rules for the six research tools; `bypassPermissions` is never used because the client refuses it for root |
| Research tools | `command_execution`, `file_change`, hosted `web_search` | `Bash`, `Edit`/`Write`, `Read`/`Glob`/`Grep`; bare mode has no hosted web tool, so open-network research runs through sandboxed shell commands |
| Command sandbox | Named permission profile (`proofgraph_worker` on Linux, `proofgraph_darwin_campaign` on macOS) | Runner-owned `sandbox` settings: enabled, `failIfUnavailable`, no unsandboxed retry, workspace writable, `control/` and `inputs/` frozen, `raw/` and client state hidden, declared runtime roots readable and never writable, network allowlist `[]` or `["*"]` by the explicit network bit |
| File tools | Same profile | `permissions.deny` rules for the same paths, `blockReadsOutsideWorkingDirectories`, declared roots as `additionalDirectories` |
| Credential | `auth.json` mounted read-only, unreadable to commands | `credentials.json` read on the trusted side; the secret enters only the client environment and is unset inside the command sandbox |
| Final manifest | `raw/last-message.json` written by the client | `structured_output` of the terminal `result` event; the runner writes the same file, and the identical inventory and byte-identity checks follow |
| Usage | `turn.completed.usage` | `result.usage`: `input_tokens`, `cache_read_input_tokens`, `output_tokens`, `output_tokens_details.thinking_tokens`; `total_cost_usd` is retained in the raw events |
| Transient retry | exact "model is at capacity" event | terminal `result` with `api_error_status` 529 (overloaded); every other error is final |
| Budget | none client-side | optional `--max-budget-usd` (client-enforced dollar ceiling) |

The Linux outer boundary is unchanged: bubblewrap mounts only the declared
runtime roots, the scratch tree, and a private state tmpfs, and the systemd
scope enforces memory and task limits. Claude Code's own Linux sandbox nests
inside that namespace; where the nested namespace cannot mount a fresh `/proc`,
`--claude-nested-sandbox` selects the client's weaker nested mode. macOS keeps
the sampled resource watchdog and the client-applied Seatbelt policy. There is
no outer sandbox around either client on macOS.

## Install and credentials

Install Claude Code with the native installer so `claude` resolves to one
versioned single-file executable, then check the version. The worker requires
2.1.259 or later for `--permission-prompts`:

```sh
claude --version
```

Create the runner-owned credential file. It is the analogue of Codex's
`auth.json`; the launcher reads it from `$PROOFGRAPH_CLAUDE_HOME`,
`~/.proofgraph-claude`, or `--claude-home`:

```sh
mkdir -p -m 700 ~/.proofgraph-claude
printf '{"kind":"api_key","secret":"%s"}\n' "$ANTHROPIC_API_KEY" > ~/.proofgraph-claude/credentials.json
chmod 600 ~/.proofgraph-claude/credentials.json
```

`kind` is `api_key` (sent as `ANTHROPIC_API_KEY`) or `oauth_token` (sent as
`CLAUDE_CODE_OAUTH_TOKEN`). Bare mode never reads the keychain or an
interactive login, so a subscription session cannot be reused implicitly; an
explicit token is required. Accounting differs between the two: an API key
yields exact per-call cost in `total_cost_usd`, while a subscription token
yields token counts without a dollar figure.

On Linux the client's sandbox also needs `bwrap` and `socat` on the command
PATH exposed to the worker (`/usr/bin` is exposed when the declared Python
lives there; otherwise pass `--runtime-root`).

## Launch

```sh
PYTHONPATH=src python3 -B -m proofgraph_research.adaptive_local \
  --run-root "$PWD/runtime/claude-campaign" --problem /absolute/problem.txt \
  --model-profile claude-opus-5-xhigh --preflight-only
```

Drop `--preflight-only` to start the campaign. `--claude` selects an explicit
native executable. Network campaigns pass the same options through
`proofgraph-network worker`; the declared execution profile then carries
`model_client`, `model`, and `model_effort`, and coordinators route Claude and
Codex workers separately.

Experiment arms declare `"model": "claude-opus-5"` together with
`["--model-profile", "claude-opus-5-xhigh"]`. The native model gateway speaks
the OpenAI Responses wire protocol and supports Codex profiles only.

## Preflight and qualification status

The Codex preflight is model-free: `codex sandbox` applies the named policy to
a local probe. Claude Code applies its sandbox only around the commands a model
turn launches, so there is no model-free probe. The Claude preflight checks the
client version, the required flags, and the credential file without a model
call. `--claude-live-preflight` additionally runs the same command probe
through one bounded real turn per network profile (effort `low`, four turns,
`--max-budget-usd 1.00`); the preflight report states whether that happened in
`claude_sandbox_live_qualified`.

What has and has not been established for this client:

- Portable tests cover configuration, settings, argv, event folding, manifest
  materialization, tool accounting, capacity classification, live progress,
  profile selection, execution-profile and network declarations, and a fake
  end-to-end macOS campaign. They use a stand-in client and never call a model.
- No live Claude Code run has been qualified on any host yet: not the command
  sandbox on macOS or Linux, not the nested Linux sandbox, not the network
  allowlist semantics of `["*"]`, and not model availability under a given
  billing arrangement. Run `--preflight-only --claude-live-preflight` on the
  target host and then a short real calibration before relying on it.
- Read minimality differs on macOS. The Codex profile grants `:minimal` read
  plus declared roots; Claude Code's sandbox leaves the host readable except
  denied paths. The worker denies the operator home directory and re-opens the
  workspace and declared roots inside it. The Linux outer namespace exposes
  only declared roots to either client, so this difference is macOS-only.
- Worker identities change with this release for both clients, because the
  shared boundary source changed. Finish running campaigns before upgrading.
