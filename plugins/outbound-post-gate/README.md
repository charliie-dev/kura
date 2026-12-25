# outbound-post-gate

Asks before a `gh` command posts text that names one of your private terms to a repository outside
your own owners. It covers `gh issue`, `gh pr`, `gh discussion`, `gh release`, `gh gist` and write
calls of `gh api`. A private term opens a dialog that shows what matched and where the post would go, and
you decide. Text the gate cannot read before the command runs is sent back to the agent to rewrite,
without a dialog.

## Install

1. Install the parser the hook reads commands with (tree-sitter and tree-sitter-bash, the same
   packages bashka and agent-guard use), once per machine:

   ```sh
   python3 -IS <plugin>/hooks/_kura_run.py --setup-pydeps
   ```

   Until they exist the hook does not run: it is an advisory gate, so nothing is blocked and
   nothing is checked.
2. Enable the plugin.
3. Create the config file below. Without it the gate does nothing.

## Configure

Copy `terms.example.toml` to `${XDG_CONFIG_HOME:-~/.config}/outbound-post-gate/terms.toml` and
fill in:

```toml
own_owners = ["your-user", "your-org"]             # posts to these owners are never checked
private_terms = ["your-org", "internal-prefix-"]    # case-insensitive substrings, 3+ characters
```

Both keys are required and no other key is allowed. A file that cannot be read, lacks a key or has
an unknown one asks on every gh post, so a broken or misspelt file is noticed. The file is yours to
keep: nothing in this plugin carries private names.

## What asks

| Target | Text | Result |
|---|---|---|
| one of `own_owners` | anything | passes |
| another owner, a gist, or unknown | contains a private term | asks, naming the terms |
| another owner or a gist | cannot be read before the command runs | denied: the agent is told how to resend it in a readable form |
| unknown | cannot be read | passes |
| any | readable, no private term | passes |

A command with several posts is judged as a whole: one unreadable post to an outside target
denies it, and otherwise a single dialog lists every target with the terms found there.
`--web` on `create` and `comment` of an issue or pull request, `gh pr create --dry-run` and `--help`
post nothing and pass.

The target is the first of these that the command gives: the owner in the path of a `gh api` call
(`repos/<owner>/…`, `orgs/<owner>/…`; `gists` is a gist); an issue, pull request or discussion URL
given as the argument of a subcommand other than `create`; `-R/--repo`; `GH_REPO` (set in front of the command, exported earlier in it, or in
the environment); the git remotes of the directory gh runs in, which is the session's working
directory moved by any literal `cd` in the command. A remote owned by someone else makes it an
outside target; a `cd` to a path that is not literal, or a `gh api` path outside `repos/` and
`orgs/`, makes it unknown. So does an argument that is only a variable (`gh pr comment "$PR"`) in a
repository of your own when no `-R` or `GH_REPO` is given, since it may hold a URL, or a URL whose owner is
a variable.

The text is the gh command's own words, except the path of a body file, and whatever it is fed:

- a heredoc or here-string on stdin, a file redirected to stdin, or `cat <files> | gh …`;
- the files named by `--body-file`, `--notes-file`, `--input`, `-F key=@file`, `gh gist create`
  and `gh gist edit`;
- `"$(cat <<'EOF' … EOF)"` and `"$(cat <file>)"` in a title or body;
- a variable the same command sets to a literal (`D=/abs/dir`, `B='text'`), and `$HOME`,
  `$TMPDIR` and `$PWD`, which are taken from the hook's own environment and directory;
- a file the same command writes with `cat`/`tee` from a heredoc or from a readable file, also
  when its path is held in a variable such as `B=$(mktemp)`.

Every field of a `gh api` write counts as text, `-f commit_id="$(git rev-parse HEAD)"` included, and
a method that is a variable counts as a write when there are fields.

Text cannot be read when it comes from another program's output (a pipe, `$(…)`, backticks), from
any other variable, from `"$@"` or an array, from `--fill` (unless `--title` and a body are
given too) or `--notes-from-tag`, from a missing, oversized (over 512 KB) or non-regular file, or
from a file the same command writes in any other way. What an `if`, `case` or loop body or the
right side of `||` assigns, writes or changes directory to counts as unknown after it. Fetching a body, editing it and posting it back in one command is therefore denied
for an outside target: write the file in one command and post it in the next.

## Limits

- Only `gh` in the command itself is seen: commit messages pushed with git, `curl` against the
  API, GitHub MCP tools, and `gh` behind an alias of your own, `eval`, `bash -c`, `xargs` or a
  script are not, nor behind a prefix other than `env`, `timeout`, `time`, `nohup`, `exec` and a
  bare `command` (`mise exec -- gh`, `noglob gh`, `command -p gh`). The body of a function defined
  in the command is read once, where it is defined: not with the arguments it is called with, and
  what it assigns is not followed. Release assets are not read.
- Other gh subcommands that send text (`gh repo edit --description`, `gh label create`,
  `gh project item-create`, `gh workflow run -f`, `gh issue artifact`, `gh gist rename`) are not
  checked.
- An unquoted variable that holds whole flags (`gh issue create $FLAGS`) is read as one argument.
- A git remote is recognised when its host contains `github`, ssh aliases such as `github-work`
  included. Behind any other alias the target is unknown.
- Short flags written together (`-ab`, `-df`) are not taken apart.
- If the command runs in a sandbox whose `$TMPDIR` differs from the hook's, a body file named
  through `$TMPDIR` is not found (or a file of the same name elsewhere is read); name it by its
  absolute path.
- A command the parser cannot read (an unclosed quote, or over 2 MB) is searched as a whole instead:
  a private term asks, nothing is denied, and a line of documentation that looks like a gh post
  counts as one. It passes as your own only when every `-R`, `GH_REPO` and thread URL in it names one
  of your owners, or it names none, has no `cd` and runs in a repository of your own.
- `gh api graphql` is not checked: a mutation names its target by node id.
- A fork cloned without an `upstream` remote looks like your own repository, although
  `gh pr create` resolves the parent over the network.
- Files written by `cp`, `mv`, `sed -i` or another program in the same command are not tracked;
  the gate reads what is on disk before the command runs.
- It guards against forgetting, not against evasion: split or encoded terms pass.
- Codex has no ask decision, so a term match passes there; the deny for unreadable text still holds.

## Switches

- Off: `touch ~/.local/state/agent-hooks/outbound-post-gate.disabled`, or
  `OUTBOUND_POST_GATE_DISABLE=1`.
- Every ask and deny is logged to `~/.local/state/agent-hooks/outbound-post-gate.jsonl` (time,
  session, target, reason, number of matched terms; never the text).
