# outbound-post-gate

Asks before a `gh` command posts text that names one of your private terms to a repository outside
your own owners. It covers `gh issue`, `gh pr`, `gh release`, `gh gist` and write calls of
`gh api`. A private term opens a dialog that shows what matched and where the post would go, and
you decide. Text the gate cannot read before the command runs is sent back to the agent to rewrite,
without a dialog.

## Configure

The gate does nothing until its config file exists. Copy `terms.example.toml` to
`${XDG_CONFIG_HOME:-~/.config}/outbound-post-gate/terms.toml` and fill in:

```toml
own_owners = ["your-user", "your-org"]             # posts to these owners are never checked
private_terms = ["your-org", "internal-prefix-"]    # case-insensitive substrings, 3+ characters
```

The file is yours to keep: nothing in this plugin carries private names.

## What asks

| Target | Text | Result |
|---|---|---|
| one of `own_owners` | anything | passes |
| another owner, a gist, or unknown | contains a private term | asks, naming the terms |
| another owner or a gist | cannot be read before the command runs | denied: the agent is told to resend with `--body-file <absolute path>` and literal text |
| unknown | cannot be read | passes |
| any | readable, no private term | passes |

Text cannot be read when it comes from stdin, `--fill`, a missing file, or a title or body that
holds `$VAR` or `$(…)`. A variable the same command sets to a literal (`D=/abs/dir`,
`B='text'`) is followed, and so is a body file the same command writes from a heredoc.

The target comes from `-R/--repo`, a GitHub URL in the command, the path of `gh api`, or the git
remotes of the working directory (any remote owned by someone else makes it an outside target).
The text is the gh command's own words, a heredoc body, and the files named by `--body-file`,
`--notes-file`, `--input`, `-F key=@file` or `gh gist create`.

A config file that cannot be parsed asks on every gh post, so a broken file is noticed.

## Limits

- Only `gh` on the command line is seen: commit messages pushed with git, `curl` against the API,
  GitHub MCP tools and `gh` calls inside a script are not.
- `gh api graphql` is not checked: a mutation names its target by node id.
- A fork cloned without an `upstream` remote looks like your own repository, although
  `gh pr create` resolves the parent over the network.
- It guards against forgetting, not against evasion: split or encoded terms pass.
- Codex has no ask decision, so a term match passes there; the deny for unreadable text still holds.

## Switches

- Off: `touch ~/.local/state/agent-hooks/outbound-post-gate.disabled`, or
  `OUTBOUND_POST_GATE_DISABLE=1`.
- Every ask and deny is logged to `~/.local/state/agent-hooks/outbound-post-gate.jsonl` (time,
  session, target, reason, number of matched terms; never the text).
