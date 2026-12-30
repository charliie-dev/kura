# bashka

Bashka hooks for Claude Code, Codex and Grok Build (ported from the home-manager integration).

The PreToolUse hook denies supported, visible network-to-shell installer calls. It never
downloads, executes an installer or returns an `allow`. Under Claude Code it rewrites tool input
in two cases (see "Rewrites"); under every other agent it only denies or stays silent. A
denied installer must be explicitly retried through the plugin's fixed runner,
`<plugin>/bin/agent-run` (the deny message names its absolute path), under the agent's existing
permissions and sandbox. Only installer denies name that runner; every other deny (parse failure,
malformed input, resource limits) asks for a simpler rewrite instead, so it cannot be read as a
request to download something.

The runner uses Bashka's normal `--non-interactive` mode with the plugin's own policy
(`bin/agent-policy.toml`): GREEN and NEUTRAL can proceed; RED, StrongGate, Critical, and errors
stop. It does not use `--check` to authorize execution. Bashka 0.12.0 uses exit 1 for both NEUTRAL
checks and errors. The tests use check codes only to verify the categories of harmless fixtures,
never to choose an execution path.

## Install

1. Install the Bashka binary with mise. The runner looks at one fixed path and never at PATH,
   mise or a fallback shell, so a missing binary fails:

   ```sh
   mise use -g github:dmtrKovalenko/bashka
   # -> ${XDG_DATA_HOME:-$HOME/.local/share}/mise/installs/github-dmtr-kovalenko-bashka/latest/bashka
   ```

2. Install the hash-locked Python packages of the PreToolUse parser (tree-sitter 0.27.0 and
   tree-sitter-bash 0.25.1) once, outside the agent:

   ```sh
   python3 -IS <plugin>/hooks/_kura_run.py --setup-pydeps
   ```

   Until they exist the PreToolUse hook blocks every Bash call (exit 2, naming this command).
3. Enable the plugin. `hooks/hooks.json` registers:

| Event | Matcher | Gate | Notes |
|---|---|---|---|
| `PreToolUse` | `Bash\|Monitor` | security, `--pydeps` | timeout 10, `onFailure: block` |
| `PostToolUseFailure` | `Bash` | advisory | timeout 5; steers a failed signing to the user |
| `PostToolUse` | `Bash` | advisory, `--agents grok` | timeout 5; Grok reports a non-zero shell exit as `PostToolUse` with `toolResult.exit_code`, and Claude must not run it after every successful call |

Not part of this plugin, and still in home-manager: the `Stop` hook (`hk agent stop-hook`) and the
`PreCompact` handoff (its own kura plugin, `precompact-handoff`). The `register-hooks`
settings.json merger is replaced by the plugin's hooks.json.

## Supported boundary

- `curl`/`wget` pipelines into Bash, sh, dash, zsh, ksh, source, `.`, eval, or raw Bashka,
  including intermediate stages, newlines, absolute executables, and known `env`, `command`, and
  `sudo` prefixes.
- Download substitutions used as shell arguments, command strings, process substitutions,
  here-strings, or here-document stdin.
- Static shell `-c` strings, static eval strings, and shell here-document code.
- Raw Bashka consumers are denied too: callers must use the fixed runner rather than choose their
  own Bashka options or config.

Nonmatches produce no output. Malformed JSON, conflicting aliases, truncated input, syntax errors,
and controlled resource failures produce a valid deny. Two shapes of valid Bash that
tree-sitter-bash 0.25.1 gets wrong are judged in an equivalent spelling (`lib/shell_text.py`), and the
call runs as written unless a rule below rewrites it: a redirect after a heredoc on a line that goes
on (`cmd <<'EOF' 2>&1 | tail`, tree-sitter/tree-sitter-bash#350) in front of the heredoc (such a call
is never rewritten), and a line that the parser reads as more words of the one before it with a `;`
in between. agent-guard and outbound-post-gate read the call
the same way; update the three plugins together, since an older one does not see such a line. A
syntax-error deny also names other valid Bash that the parser rejects and its rewrite: a bare `==` word, two heredocs on one line, and
parentheses inside `${var:+...}`. The parser takes the words of a group, loop, branch or function
behind `time` and `!` for plain ones, and puts what follows a heredoc on its line
(`cmd <<EOF | tail`) under the heredoc; such a text is judged a second time with blanks in place of
the `time`, `!` or heredoc, which the parser reads right. A simple command, declaration, `unset` or
file redirect that still holds a bare newline between two of its words is denied ("the parser read two
lines as one command"): tree-sitter-bash 0.25.1 can drop the newline after a pipeline of three or more
stages, and drops
it after a command when the next line starts with a backslash (`\git …`). It then reads the next
line as more words of the command (or of a redirect ending it), which hides that line's command
from every rule; the hint says to end the earlier line with `;`. A line of assignments read
together with the command below it (`A=1 B=2`, newline, `make`) hides nothing and passes, and so
does a here-document's own line read together with the first line of its data (a shell's
here-document is checked line by line all the same). Every
here-document is also checked by a line scan independent of the parser (plain delimiter word,
terminator line exactly the delimiter, same end line as the parser, no trailing backslash before
the terminator in an unquoted body): a disagreement is denied ("the parser and the shell would
end a here-document at different lines"), because the text after the parser's end is a command no
rule sees. This catches the shapes found so far, not every possible disagreement.
ANSI-C quoting in executable names and static shell/eval code is rejected rather
than decoded; ordinary ANSI-C-quoted arguments to commands such as printf pass. Claude snake_case
and Grok camelCase fields are supported together, including `PreToolUse`/`pre_tool_use` and
`Bash`/`run_terminal_command` equivalents (kura's runner normalizes Grok and Codex payloads to
Claude's shape and keeps the original keys).

This is not a shell interpreter or a general sandbox. Classification is conservative for visible
connections and does not prove whether every connected stage actually consumes its input. Files
downloaded and executed later (even in one tool call), aliases, dynamic executable variables,
dynamic eval strings, unknown wrapper options such as `env -S`, other programming languages, and
other execution tools are outside the boundary. Nonexecuting quoted text, comments, ordinary
package commands, and standalone downloads pass unchanged.

Bashka checks and executes the same top-level source through its native Bash runner. This does
not guarantee the provenance of later downloads. Scripts requiring sh/zsh/source-specific
semantics must not be silently changed to Bash. There is no credential isolation, and ordinary
installer environment remains available. The installed Bashka binary and the `bash` the runner
resolves are trusted; this does not defend against a malicious process running as the same user.

## Rewrites

Under Claude Code the hook answers two cases for a Bash call with `updatedInput` instead of a deny:
the output carries the whole tool input with only `command` changed and no `permissionDecision`,
so the rewritten call still goes through the normal permission flow. Everything else behaves as
without this feature. Every rewritten text goes through the whole decision again and must come out
clean, otherwise the original command is judged as it was.

**Recursive grep, never denied.** A bare `grep` with a recursive flag (`-r`, `-R`, combined short
flags such as `-rnA3`, `--recursive`, `--dereference-recursive`) becomes `command grep` wherever this shell runs it:
at a command position of the parsed top-level code, inside branches, loops, functions, groups,
subshells and `$(...)`, and after the reserved word `time` with its options and `NAME=value` words
when it starts the pipeline. Left alone: heredoc bodies, strings, code handed to another shell
(`bash -c`, a heredoc fed to a shell) or to `eval`, `a | time grep -r`, an external `time`, a
command that defines a `grep` function or runs code the hook does not see (`source`, `eval`, `trap`,
…, see below), a Monitor command, auto mode, and every other agent.

**Pipefail, a closed list.** A test, lint, type-check or build whose exit status is hidden by a pipe
gets `set -o pipefail; ` in front only when hidden statuses are the sole issue, nothing at the top
level runs code the hook does not see (`eval`, `source`, `.`, `trap`, `builtin`, `alias`, a function
named `tail`, or a group in braces, loop, branch or function behind `!` or `time`), no heredoc is
itself piped on its line (`cmd <<EOF | tail`), the text does not mention the option itself
(`pipefail`, `SHELLOPTS`), no `set`, `setopt`, `unsetopt` or `shopt` lists the options or takes a
word the hook cannot read, the check itself is the first stage (alone in its group if it has one; a
list, loop or branch may end with a guard's status, a background job always with 0), no later stage
has its input redirected, and either

1. every pipeline of the command, substitutions included, is a check followed only by `tail` stages
   that take counts and no file (such a `tail` reads everything and returns 0, so the pipeline's
   status becomes the check's and nothing else changes; position does not matter), or
2. the command has exactly one pipeline, of exactly two stages (a check and `head`, `grep`, `rg` or
   such a `tail`), and it is the last thing the command does: only the program, `&&`/`||`
   lists and redirections above it, last in each, not in the background.

Everything else keeps the deny. What the prefix does not do is the same as after a resend with
pipefail:

- Without `set -e` a failing check does not stop later statements: `pytest | tail -3; git status`
  still ends with the status of `git status`.
- A status nothing reads stays unread: a background job, `export X=$(pytest | tail -1)`.
- A pager that stops reading early (`head`, `grep -q`) can end a passing check with 141, or 120 for
  Python.

The PreToolUse matcher is `Bash|Monitor`, so the hook also sees commands started by the Monitor
tool (Claude Code applies `updatedInput` there when the matcher includes Monitor). This hook
chooses not to rewrite a Monitor command: the pipefail case gets its deny, a grep is left alone,
every other rule applies as for Bash, and a Monitor call without a `command` (a WebSocket watch)
produces no output. Nothing is rewritten in auto mode either: it reviews a call before the hooks
run, and after a rewrite it can refuse other calls of the same reply (claude-code issue 109300).
Codex, Grok Build and pi (`KURA_AGENT`, `GROK_PLUGIN_ROOT`, `PLUGIN_ROOT`, same order as the
runner) keep the pipefail deny and never see a grep rule. Hooks run in parallel and Claude Code
keeps the rewrite of whichever hook finishes last when two hooks rewrite the same call, so no other
hook should rewrite a Bash command; a deny from any hook beats a rewrite.

## Sandbox compatibility

The hook also denies forms that fail with `Operation not permitted` under the Claude Code
sandbox, with a separate "Policy guard" reason: Apple `/usr/bin/diff`
named with `<(...)` operands, any output `>(...)`, and static writes under `/tmp` or
`/private/tmp` outside the sandbox's own `/tmp/claude*` tree (write redirects,
`mktemp`/`mkdir`/`touch`/`tee` operands, and the destination of `cp`/`mv`/`install`/`ln`), plus the
git rule below. Input
`<(...)` to other tools, including plain `diff`, passes: GNU diff on PATH reads `/dev/fd/N` in the
sandbox where Apple diff fails. An installer deny takes precedence. Dynamic paths such as
`$TMPDIR/...` and temp paths chosen inside other languages are out of scope.

These four rules are policy issues only when `sandbox.enabled` is `true` in
`$CLAUDE_CONFIG_DIR/settings.json` (else `~/.claude/settings.json`), in the managed settings files
(`/Library/Application Support/ClaudeCode/managed-settings.json` and `managed-settings.d/*.json` on
macOS, `/etc/claude-code/managed-settings.json` and its `.d` on Linux) or in `.claude/settings.json`
or `.claude/settings.local.json` of a project directory: for `$CLAUDE_PROJECT_DIR` and the payload
`cwd` (as given and as real paths), that directory and its ancestors up to the first one holding a
`.git` entry, or only the directory itself when there is none, plus the main checkout when that
`.git` is a worktree file (a relative `gitdir:` is resolved against the file's directory). Any file
that enables them is enough: a higher-priority `enabled: false` does not turn them off, which is
the conservative direction. A settings file that exists but cannot be read or parsed, a non-object
file, a non-object `sandbox` value (`null` counts as absent), an `enabled` other than `false` or a
worktree `.git` file that cannot be followed counts as enabled. `--settings`, MDM and server-managed
settings cannot be seen. The tests point `KURA_MANAGED_SETTINGS_DIR` at a temporary directory to
stay away from the real managed files. Other agents have no such setting here and always get these
rules. While they apply, `dangerouslyDisableSandbox` is no way around them. The signing rules and
the exit-status rules below do not depend on the sandbox.

Git operations listed in `sandbox.excludedCommands` (`push`, `fetch`, `pull`, `ls-remote`,
`clone`, `worktree add`, `remote set-url`, `branch --set-upstream-to`, tag creation) must be the
whole command: one plain `git ...` call, optionally with leading env assignments and file
redirects. Measured on Claude Code 2.1.288, excludedCommands only honors trailing-`*` prefix
patterns and keeps pipes, lists, heredocs and wrapped calls sandboxed, so a compound or wrapped
form is denied with a request to split it. `git -C <path> ...` never matches; when it is
standalone it passes unchanged.

Commit and tag signing must stay on: `--no-gpg-sign`, `--no-sign`, a false
`-c commit.gpgsign=`/`-c tag.gpgsign=` and `git config` writes or unsets of those keys are
denied. A test, lint, type-check or build whose exit status is hidden by a pager without
`pipefail`, overwritten by a later `echo`, or discarded with `|| true` is denied too. Not seen: a
pager in a group or subshell of a later stage (`pytest | (tail -5)`), a check in a branch of an `if`
or `case` with a later command behind it, a `set -e` that a `!` in front of its group switches off,
and all but the last round of a loop, which ends with that round's status. A `set -e` counts only at
the start of the group or loop body the check is in, so `set -e`, newline, `{ pytest; echo done; }`
is denied. These policy denials share one "Policy guard" reason.

The `PostToolUseFailure` hook is separate. When the failure text shows an unreachable signing
agent or missing signing key, it adds context telling the agent to stop and ask the user to
restart the ssh-signing-agent service instead of bypassing signing (the context names the macOS
`launchctl` and Linux `systemctl --user` commands of the home-manager setup); other failures,
successes and malformed input produce no output. Claude reports the failure as
`PostToolUseFailure` with an `error` string. Grok fires `PostToolUseFailure` only for dispatch
failures and reports a non-zero `run_terminal_command` exit as `PostToolUse` with
`toolResult.exit_code`; the third hook entry covers that for Grok only.

## The runner and `bin/agent-run`

`bin/agent-run` starts with `#!/usr/bin/env -S python3 -IS`, so the working directory, Python
environment search paths, user site and site customization do not control imports. It clears
inherited Bash startup controls (`BASH_ENV`, `ENV`, `BASHOPTS`, `SHELLOPTS`, `CDPATH`,
`GLOBIGNORE`), exported Bash functions, `BASHFLAGS_*`, and loader injection variables
(`DYLD_*`, `LD_*`), and puts the `bash` directory first on PATH. Installer arguments follow two
literal `--` arguments, yielding native `bash -s -- <installer arguments>`.

Trade-off against the Nix setup: home-manager pinned a store `bash`. Here the directory of the
`bash` that PATH resolves at run time (`realpath`) leads PATH, so a hostile PATH can choose which
bash Bashka drives. The binary path itself cannot be swapped by an environment variable other
than `XDG_DATA_HOME`/`HOME`. The policy is `bin/agent-policy.toml`, found from the real path of
the script, never the working directory.

## Limits and failure behavior

Budgets are shared across nested parses: 1 MiB JSON, 1 MiB cumulative UTF-8 source, 50,000 AST
nodes, depth 32, eight nested parses (source, nodes and parses count again for a rewritten text),
two seconds of parser/AST work, and three seconds total including stdin (counted from when the core
starts, after the runner). tree-sitter needs a
callable source and a two-argument `progress_callback(offset, has_error)`; parsing bytes ignores
progress callbacks. Original UTF-8 slices, not `node.text`, supply node content. The python
binding is 0.27.0 (home-manager used 0.25.2); the `Parser.parse(read_callback, progress_callback=)`
call is unchanged, and the grammar stays tree-sitter-bash 0.25.1.

`hooks.json` carries `"onFailure": "block"` for the PreToolUse security gate: Claude Code 2.1.295
and later, and Codex, block the Bash call when the hook cannot start, crashes with an exit code
other than 0 or 2, or reaches the host timeout. Grok ignores the field and fails open. Before
Claude Code 2.1.295 a hook that cannot start (for example when `python3` is not on PATH) also
fails open. A crash of the core and missing packages are blocked by the runner itself. On every
platform, extreme scheduling pauses or other hooks rewriting input afterward can bypass this
guard.

## Other agents

- Codex: the core's deny passes through the runner unchanged; `ask` does not occur here. The
  PostToolUseFailure entry is untested against a live Codex (only a Codex-shaped payload is).
- Grok: PreToolUse matches `Bash` (Grok's `run_terminal_command`); the runner refuses a truncated
  tool input before the core sees it. A payload that is not valid UTF-8 reaches the core byte for
  byte and is denied there, as under Claude Code.
- Claude Code: the core runs in the runner's process with stdin untouched.

## Tests

`mise run test` runs `plugins/bashka/tests/test_*.py` (each also runs alone with
`python3 -IS plugins/bashka/tests/test_<name>.py`). They are synthetic: temporary directories with
their own HOME and XDG variables, never live settings. They start the hook the way hooks.json
does, as Claude by default and with Grok and Codex environments for the agent-shaped cases.
Native fixtures run the pinned Bashka 0.12.0 (`mise.toml` installs it, `mise install`) and fail,
not skip, when the binary is missing or its SHA256 differs from the pinned release asset
(darwin arm64/x86_64, linux aarch64/x86_64 musl). Downloads in severity fixtures sit in
constant-false branches and never run.
