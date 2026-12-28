# kura

Atomic agent-harness plugins (skills, hooks, subagents) for Claude Code, Codex, Grok Build and pi.
One capability per plugin: what you install together and turn off together ships as one plugin.

## Install

Claude Code:

```sh
claude plugin marketplace add charliie-dev/kura
claude plugin install dotenv-read-gate@kura
```

Codex (reads the same `.claude-plugin/` manifests; plugin hooks run after you trust them in `/hooks`):

```sh
codex plugin marketplace add charliie-dev/kura
codex plugin install dotenv-read-gate@kura
```

Grok Build (reads the same manifests; hooks run after `--trust`):

```sh
grok plugin marketplace add charliie-dev/kura
grok plugin install dotenv-read-gate --trust
```

pi (skills only for now; one package for the whole repo, filter in settings):

```sh
pi install git:github.com/charliie-dev/kura
```

### Python packages for hooks

Hooks start with the `python3` on PATH and use the standard library. A plugin whose hooks import
third-party packages (bashka, agent-guard and outbound-post-gate need tree-sitter) ships a hash-locked
`hooks/pydeps.txt`; install it once per machine and Python version (needs `uv`):

```sh
python3 -IS ~/.claude/plugins/cache/kura/<plugin>/<version>/hooks/_kura_run.py --setup-pydeps
```

The packages go to `${XDG_DATA_HOME:-~/.local/share}/kura/pydeps/<lock digest>-cp<python>`, wheels
only, every hash checked. Plugins with the same lock share one directory. Until it exists a
security gate blocks the call and names the command above with the plugin's real path; after a
`python3` upgrade it is needed again.

### Subagents

Claude Code and Grok Build load a plugin's `agents/*.md` with the plugin. Codex plugins cannot
ship agents and pi has no native subagents, so the build also writes per-agent copies that you
install from a checkout of this repo:

```sh
mise run install:codex-agents   # -> ${CODEX_HOME:-~/.codex}/agents/*.toml
mise run install:pi-agents      # -> ${PI_CODING_AGENT_DIR:-~/.pi/agent}/agents/*.md
```

pi needs a subagent extension to use them (for example pi's `examples/extensions/subagent`); kura
does not ship one. Neither copy carries Claude Code's `model`, `effort` or tool restrictions:
Codex agents inherit the parent's model and sandbox, pi agents get the mapped built-in tools.
Agents that preload skills in Claude Code are told to load them instead.

## Layout

```
plugins/<name>/
  plugin.toml               source of truth (edit this)
  skills/<skill>/SKILL.md   Agent Skills
  agents/<agent>.md         subagent definitions (Claude Code format)
  hooks/<core>.py           hook cores, written against Claude Code's hook protocol
  tests/                    fixtures, run by `mise run test`
  .claude-plugin/plugin.json, hooks/hooks.json, hooks/_kura_run.py   generated
lib/run.py                  hook runner copied into every plugin with hooks
tools/build.py              generator
```

Codex and Grok Build both read `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json` and
`hooks/hooks.json`, and both set `CLAUDE_PLUGIN_ROOT`, so one set of generated files serves all
three. Their hook payloads differ, so every hook runs through `_kura_run.py`, which rewrites the
payload into Claude Code's shape (Grok's camelCase keys and tool names, Codex `apply_patch` split
per file, pi's lowercase tools) and rewrites answers an agent reads differently (Codex has no
`ask`: a security gate denies instead).

## Develop

```sh
mise run build   # regenerate after editing plugin.toml, lib/run.py or a skill
mise run ci      # what CI runs: generated files up to date, then all tests
```

`plugin.toml`:

```toml
name = "dotenv-read-gate"          # equals the directory name
version = "0.1.0"
description = "..."
category = "security"
keywords = ["security"]
license = "MIT"
targets = ["claude", "codex", "grok", "pi"]   # default: all

[[hook]]
event = "PreToolUse"
matcher = "Read|Bash"              # Claude Code tool names; Codex and Grok map them
script = "dotenv_read_gate.py"     # in hooks/
gate = "security"                  # security: undecidable cases deny; advisory: pass
timeout = 10
# agents = ["grok"]                # run only under these agents (default: all)
# pydeps = true                    # import the plugin-level `pydeps = "<lock>"` packages
# explain = true                   # PreToolUse only: append the ask explainer's reading to asks
```

`explain = true` copies `lib/ask_explainer.py` into the plugin as `hooks/_kura_explain.py` (with its
license next to it) and runs the core through it. In Claude Code every `ask` the core returns gets
a short Haiku reading of the call (`claude -p --model haiku --safe-mode`, at most 12 seconds); other
decisions pass through untouched, and `~/.local/state/agent-hooks/ask-explainer.disabled` turns it
off. Claude Code shows a hook's reason only when that hook is the dialog's sole cause, so an ask a
`permissions.ask` rule also matches, or an unsandboxed Bash call, shows no reading.

A security gate's hooks.json entry also gets `"onFailure": "block"`: Claude Code (2.1.295 and
later) and Codex then block the call when the hook cannot start, crashes or times out. Grok ignores
the field and fails open.

Plugin-level `pydeps = "tree-sitter"` copies `lib/pydeps/tree-sitter.txt` (generated from
`tree-sitter.in` with `uv pip compile --generate-hashes`) into `hooks/pydeps.txt`.
`mise run setup:pydeps` installs every plugin's lock; `mise run test` runs it first.

## Skill evals

Some plugins carry `evals/<case>/` suites for `claude plugin eval`
(https://code.claude.com/docs/en/plugin-evals): each case is a `prompt.md` (the user's request
plus run limits) and `graders/*.md`. A skill gets two kinds of case:

- should fire: a request phrased the way a user types it, graded by `tool_used: Skill` and, where
  the result is checkable, a `regex` on the answer;
- should not fire: a near miss that belongs to another skill, graded by a `tool_used: Skill` with
  `min: 0`, `max: 0` and `arm: both`.

They run on this machine only, on your own Claude Code login, and cost model usage
(cases × runs agent runs, twice with the baseline). `tests/test_evals.py` checks their shape
offline in `mise run test`; the graders are all free (`tool_used`, `regex`), so no judge model is
called.

```sh
mise run eval compose-lint         # plugin loaded only: trigger and outcome scores
mise run eval:delta compose-lint   # with and without the plugin: the delta the skill adds
```

Both pin `--model claude-opus-5-5` and a cost ceiling (3 and 6 USD). Add
`--judge-model <model>` to the command if a case gains an `llm` grader. Results land in
`plugins/<p>/evals/results/`, which git ignores. Suites so far: compose-lint, gate-authoring,
handoff (trigger only: delivering a handoff needs Rex).

## Related reading

Many plugins here are adapted, in whole or in part, from [gggodlin-cc-harness][harness]; adapted
files name their upstream in a header comment. Its author explains the reasoning behind several of
the originals on [blog.gggodlin.com][blog] (in Traditional Chinese):

- model-routing-gate: [model-routing] (a gate that blocks subagent dispatches naming no model)
- pr-review: [decouple-review-standards] (one standards catalog, shared reviewer method),
  [one-model-not-enough] (Codex and Gemini seats, cross-verification), [review-materiality-gate]
  (the final materiality gate), [sem-blast-radius] (the sem blast-radius step)
- imp (contract-review): [spec-review-round] (reviewing a spec before implementation)
- read-image-shrink: [compress-storage-not-meaning] (the 150 KB / 1568 px `sips` hook)
- always-on-size-gate: [workflow-change-backtest] (backtesting the gate on past commits; the
  net-growth condition)
- model-drift-watch: [decouple-workflow-from-models] (the motivation only: an alias such as `opus`
  can start resolving to another model)

Different approaches to the same problem; these plugins are not adapted from them:

- agent-guard: [dcg-safety-lock] (a third-party shell guard with a human-entered release code;
  agent-guard's ask explainer is adapted from the harness, and no post covers it)
- precompact-handoff: [compact-guard] (a checkpoint restored after compaction, where this plugin
  adds instructions to the compaction prompt)

[harness]: https://github.com/GGGODLIN/gggodlin-cc-harness
[blog]: https://blog.gggodlin.com/
[model-routing]: https://blog.gggodlin.com/blog/model-routing/
[decouple-review-standards]: https://blog.gggodlin.com/blog/decouple-review-standards/
[one-model-not-enough]: https://blog.gggodlin.com/blog/one-model-not-enough/
[review-materiality-gate]: https://blog.gggodlin.com/blog/review-materiality-gate/
[sem-blast-radius]: https://blog.gggodlin.com/blog/sem-blast-radius/
[spec-review-round]: https://blog.gggodlin.com/blog/spec-review-round/
[compress-storage-not-meaning]: https://blog.gggodlin.com/blog/compress-storage-not-meaning/
[workflow-change-backtest]: https://blog.gggodlin.com/blog/workflow-change-backtest/
[decouple-workflow-from-models]: https://blog.gggodlin.com/blog/decouple-workflow-from-models/
[dcg-safety-lock]: https://blog.gggodlin.com/blog/dcg-safety-lock/
[compact-guard]: https://blog.gggodlin.com/blog/compact-guard/

## License

MIT. Plugins adapted from other projects carry their upstream license beside the code
(`plugins/<name>/LICENSE-*`).
