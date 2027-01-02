# agent-guard

Claude Code is assumed to run with `permissions.defaultMode: "bypassPermissions"`. These hooks put
back a confirmation for the calls that change production, cloud state or installed
software, and make discarded work recoverable instead of asking about every deletion.

| Area | Behaviour |
|---|---|
| Prod over ssh (`ssh_hosts`) | read-only remote commands pass; anything else, an interactive session or a piped script asks. `sed`, `curl`, `wget`, `openssl` and `kubectl` always ask on a prod host, since their write forms hide in option clusters and scripts (`sed -ri`, `curl -fsSLo`). A bare program given only `--help` or `--version` (`otelcol-contrib --version`, also `curl --version`) is read-only. `-V` is not (verbose or verify for many tools, and `sh -V` still runs stdin); a path-named program (`/opt/x/deploy --version`), a shell, `reboot`/`shutdown`/`systemctl`-style tools, or a name with a rollout word (`deploy --help`) or an action word (`restart-app`, `backup`, `purge-cache`, …) may ignore its flags and keeps the check. Hops from a prod host to non-prod hosts pass. `gcloud compute ssh` is judged the same way when the VM (its name, not its numeric id) and `--project` (its id, not its number) are spelled out and it carries nothing but `--zone`, `--command`, `--quiet`/`-q`, `--tunnel-through-iap`, `--internal-ip` and, behind `--`, `-o` with `BatchMode`, `LogLevel`, `ConnectTimeout`, `ConnectionAttempts` or `ServerAlive…`; its host is prod when the VM matches `ssh_hosts` or a prod value (`values`) is anywhere in the name of the VM or the project (`shop-prod-db`, `web-prod01`, and `product-db` too), and a further `ssh` hop from such a VM always asks. Everything else, or an empty `values`, asks as a cloud change. On other VMs writes pass and the command is not read, as with `ssh`, so a hop from there to a prod host passes too. On every VM, prod included, a call that passes may also add your public key: gcloud writes it to the project, the VM or the OS Login profile on first use and for a new `user@` |
| Prod copies and arguments | `scp`/`rsync` to a prod host asks. `--env/--stage/--target/--profile/--context prod` and `*ENV=prod` ask only when the command also names a rollout action (`deploy.sh`, `db:migrate`, `apply`, …), and so do runner tasks such as `deploy:prod`; a prod value alone (`NODE_ENV=production npm run build`) is a local build flavour. `--target` of `docker`/`podman`/`cargo` builds is a stage, not an environment |
| Prod MCP servers (`mcp_servers`) | tools whose names do not start with a read verb, or that also contain a write word (`find_and_replace`, `getOrCreateUser`), ask |
| Cloud and infrastructure | mutating verbs of `gcloud`, `gsutil`, `az`, `cf`, `gws` and `terraform`/`tofu` ask; for `aws` every operation asks except reads (`describe-`, `get-`, `list-`, `s3 ls`, …); `bq query` asks unless it is a plain `SELECT`/`WITH` without a destination table; write requests from `curl` to cloud APIs ask. Passing: `gcloud sql instances execute-sql` with one spelled-out query that only reads (a `SELECT` or `WITH` with no word that changes something and no function outside a fixed list, so `nextval()`, `INTO`, `FOR UPDATE`, `WITH d AS (DELETE …)` and a function of the database ask; on every project, by the owner's choice), `cf schema …`, `--dry-run` on the `cf` families whose every write takes it (not `--dry-run false`), `cf rulesets entrypoint replace --validate-only`, `aws … --generate-cli-skeleton`, `aws` `count-*`, and a `curl` whose body or header alone names a cloud host. A command named by a variable (`$TF apply`, `"${cmd[@]}"`) is also judged with each value the text gives it, and one in a helper (`run() { "$@"; }`, `--sql="$1"`) with the arguments of each call, in every definition it has by then. SQL that a helper takes from its arguments asks all the same when the helper uses `shift` or `set`, when the call exports or prints it for another shell (`export -f`, `declare -f`, `set -a`) or has a `coproc` or `alias`, or when nothing in the call runs it |
| Installers and package runners | One-shot runners (`npx`, `bunx`, `pnpx`, `aubx`, `uvx`, `uv tool run`, `npm exec/x`, `pnpm/yarn dlx`, `aube/bun x`, `nix shell/run`, `mise exec/x <backend>:…`) pass when Claude Code runs the call inside its sandbox, and the command they launch is checked like any other, with the runner's redirects (a heredoc fed to a launched or interactive shell is read as its script); `nix run`'s words after the installable belong to the program, with or without `--`, and the program is the attribute's main program (`nixpkgs#awscli2` runs `aws`); `mise exec -c`, `nix develop -c` and `nix-shell --run` strings are checked; `npm/pnpm/yarn/bun create`, `npm init <pkg>` and `uv run --with` count as runners; global options with values before the subcommand (`pnpm --filter web add`, `nix --option a b run`, `mise -C dir x`) are skipped; `go run <module>@<exact version>` (a `vX.Y.Z` tag or a full 40-hex commit, no `-exec`) counts as a runner too, `@latest`, a branch or a partial version asks; a run-time word in an option value (`uvx --from "git+…@$REV" mutator "$@"`) does not matter when it is its own word, only the command name does (`--registry="$R"` joined with `=` still asks); a runner called with nothing but `--version`/`--help`/`-h` passes everywhere, nothing is fetched (`-V` too for `uvx` and `aubx`; `npx -V` reads stdin; behind a subcommand, `npm exec --help` or `nix run --help`, it still asks); with `dangerouslyDisableSandbox` (ignored when no settings file turns `sandbox.enabled` on: `$CLAUDE_CONFIG_DIR/settings.json` (else `~/.claude/settings.json`) must exist, plus the managed files, and `.claude/settings.json`/`settings.local.json` in `$CLAUDE_PROJECT_DIR`, the call's directory, their ancestors up to the first `.git` (none without one) and a worktree's main checkout; a file that says `true` or cannot be read or parsed keeps the flag in force; `--settings`, MDM and server-managed settings cannot be seen), under Codex, Grok Build or pi, or when the launched command cannot be told (`npx -c`, a run-time command name) they ask. **With the sandbox off nothing contains what a runner fetches: it passes all the same, by the owner's choice.** New or global package installs, `brew install`, `cargo/go install`, `pipx`, `mise use/install <backend>:…`, `nix profile install`, `nix-shell -p` always ask; lockfile restores (`npm ci`, `npm install`, `--frozen-lockfile`, `uv sync`, `mise install`) pass |
| Cloud permit | a JSON file in `~/.local/state/agent-hooks/agent-guard-permits/` (`{"tool": "gcloud", "projects": [...], "expires": ...}`, created by a write the owner approved (the file name must end in `.json`; the 32 newest files count; one that the group or others may write does not, nor does any in such a directory, so with umask 002 run `chmod go-w` on both), valid at most 8 hours from its mtime) lets `gcloud` changes in the listed non-production projects pass without asking, but only for a command the hook can read to its real end as plain literal words (a variable the call sets once to a literal counts as its value), whose path and verb are in a fixed table (compute, sql, container, run services and jobs, secrets, privateca, certificate-manager, dns zones and response policies, logging, monitoring, services, network-connectivity), that carries only flags from a closed list, names `--project <id>` once, and holds no other project, organization or registry resource, no credential path, no relative file while the directory is not known, no production value anywhere in the call (nor one put together from quoted pieces) and no `--`; a call that also runs `gcloud auth` or `gcloud config` keeps its dialog. A permit is not used when the hook could not read the whole call as the shell does, and covers nothing when the target list has no `values`. Anything that opens a resource to the internet or changes who may use it stays uncovered (a new VM or service may still get a public address by default, and a value may refer to another project's image, bucket or Cloud SQL instance). With a live permit a gcloud call that fails only on run-time words, words after a redirect or a missing `--project` is denied with an instruction to write it literally; everything else asks as before. Any Bash call naming `agent-guard-permits` asks. Claude Code only; each pass is logged to `permits.log` (path, verb and project only) |
| Credentials | Bash words, and the target of an input redirect (`cat < ~/.aws/credentials`), naming credential paths (except for `ls`, `stat`, `test`, `[`, `echo` and `printf`, which show no content, unless their output goes to `xargs`, a loop, a file or another command's words) (gcloud, kube, sops-nix, age, aws, docker, netrc, gh, npmrc, pypirc, ssh keys) and token or secret reads (`gh auth token`, `gcloud auth print-*`, `gcloud secrets versions access`, `aws secretsmanager get-secret-value`, `aws ssm get-parameter --with-decryption`, `sops -d`, …) ask; given only `--help` and bare words (`sops decrypt --help`) they pass. `--version` and `-V` do not count (`sops decrypt FILE --version` still reads FILE), nor do an operand with a dot or slash, another flag or a run-time word. macOS `security` keychain reads get no such exception. Read of the same paths (also `~/.vault-token`, `~/.azure`, `~/.git-credentials`, Claude Code's `.credentials.json`) asks too (formerly `permissions.ask` rules in settings.json, moved here so the dialog carries the ask explainer's reading). Grep asks when its search root (`path`, else the cwd) is inside a credential path or above one that exists (`path=~`, `path=~/.config/gh`, cwd `~` with `glob=.npmrc`), since Grep reads hidden files; a single credential file is skipped when the `glob` or `type` filter excludes its name, a directory never is. Glob lists names only and asks when its pattern's fixed part (joined to `path`/cwd, after brace expansion) lies inside a credential path. Paths also compare without the `/System/Volumes/Data` firmlink. The ssh files the sandbox allows reading pass |
| sudo | `sudo` in a position that runs a program asks, case-insensitively: a leading wrapper or the command itself (`sudo x`, `SUDO x`, `sudo echo hi`, `env A=1 sudo x`, `command sudo x`, `=sudo x`) or the program that `xargs`, `find -exec`, `fd -x`, `noglob`/`builtin`/`exec -a` or `env -S` runs, including the `-c` line of a shell they start (`xargs -I{} sh -c 'sudo rm {}'`) and every command of a quoted line given to a launcher (`watch 'cd /tmp && sudo ls'`); so do `su`, `doas`, `pkexec`, `run0` and `osascript … with administrator privileges`. Formerly the settings rule `Bash(sudo:*)`. An argument anywhere else only mentions it and passes (`command -v sudo`, `which sudo`, `git checkout -b fix/sudo`, `rg sudo`). Not recognised: a command word built by brace expansion or at run time, sudo inside a here-string handed to a shell (`bash <<< 'sudo x'`) |
| git discards | `checkout -f` (also with `-b` or `-B`), `checkout` with a path or `--`/`.` (not with `-b`, `-B`, `--orphan` or `--detach`, which are no discard without `-f`), `switch -f`/`--discard-changes`, `restore` (not `--staged` alone), `reset --hard`, `stash drop/clear` first save `git stash create` (or the stashes) as `refs/agent-safety/<time>`, then pass. When the discard also moves a branch (`reset --hard <ref>`, `switch -f -C`, `checkout -f -B`), the current HEAD is saved too as `refs/agent-safety/<time>-<pid>-<n>-head` (with local changes the stash commit already has it as its parent), and so is every local branch the command text names (`refs/agent-safety/<time>-<pid>-<n>-branch-<k>`), so `git checkout main && git reset --hard origin/main` keeps main's unpushed commits reachable; a branch the text does not name is not saved, and nothing is saved for a worktree the same call creates or while HEAD is unborn. Logged to `~/.local/state/agent-guard/snapshots.log`. An untracked repository (`git -C "$dir"`, `--git-dir`/`--work-tree`, `GIT_DIR`/`GIT_WORK_TREE` assigned or exported, after `cd -`, `popd`, or a `cd` into a missing directory) asks, and so does a discard that can only run outside a work tree; an unborn branch has nothing to snapshot and passes; for a directory that `mkdir`, `git clone`, `git init` or `git worktree add` creates earlier in the same call, the repository around it counts, and since creating one may fail, so does the place before `cd new`, unless `&&` or `\|\| exit` rules it out. `cd` inside a subshell, pipeline stage (zsh runs the last one in this shell), background job (of `a && b &` zsh runs only `b` in one), command substitution, `bash -c`, `nix-shell --run`, `mise x -c` or a heredoc for `nix develop` does not move later commands; a function body is read where the function is called, and a command named only at run time (`"$@"`) may be any function defined before it. What succeeds and what fails is followed apart (`&&`, `\|\|`, `if`, loops, `exit`, `return`), and where the shell may be in one of several directories (a `cd` in a branch or loop, zsh's `command cd`) a discard is snapshotted in each of them, or asks when one of them is not known or there are more than 24. What `xargs` and `trap` run is read too, a trap in every directory the shell is in once it is set. Picking a conflict side (`--ours`, `--theirs`, `--merge`) is not a discard; any other discard while paths are unmerged asks. `git clean -f` asks. A name the call writes once, as a plain top-level assignment (not `export R=…`), to a word of letters, digits and `_./@+:-` and spells nowhere else is replaced by its value before the check, unless the call runs `eval`, `source` or `.`, holds a CR, a no-break or full-width space, or the hook cannot confirm where a heredoc before the use ends (`R=/path; git -C "$R" reset --hard` snapshots `/path`, also inside `if`, `for` and functions; `cd "$R"` resolves as a statement of its own or the first of an `&&`/`\|\|` list, at top level, in a subshell or in a command substitution, not in a branch or loop); any other variable keeps asking as before |
| Human-controlled switches | writes to `settings.json`/`settings.local.json` in the Claude config dir (`$CLAUDE_CONFIG_DIR`, else `~/.claude`) or any `.claude` dir, to `<config>/hooks/` and the global state file `.claude.json` (`$CLAUDE_CONFIG_DIR/.claude.json` when set, else `$HOME/.claude.json`, where Claude Code keeps it, and `~/.claude/.claude.json`), and anywhere under `~/.local/state/agent-hooks` or `~/.local/state/read-image-shrink` ask. Write/Edit/MultiEdit/NotebookEdit paths are first resolved the way the tools do (leading `~`/`~/` with HOME, relative to the cwd, `..` folded lexically); every path component compares case-insensitively, since APFS writes `~/.config/CLAUDE/Settings.json` to the real file. Bash writes count redirects (also `exec 3> f`, `exec >f` and a command named at run time), `sed -i`/`perl -i`/`yq -i`, `rm`/`touch`/`chmod`/`tee`/`mv`/… operands, `dd of=`, and `cp`/`mv`/`install`/`ln`/`rsync` destinations including the names they create inside a destination directory (`cp -t`, a trailing `/`, an existing directory); a `cp`/`rsync` source ending in `/` or `/.` copies unknown names and counts as `settings.json`. A recursive copy of a directory that itself lands on a switch (`cp -r tpl/.claude repo/`) is not recognised; `exec 3<> f` does not parse and is left to the Bashka plugin's parse-failure deny |
| git hooks | `--no-verify` on `push`, `commit`, `merge`, `rebase` and `am`, `commit -n`, `git -c core.hooksPath=…`/`hook.*` and writes to those `git config` keys ask; a `-c` whose key is spelled out and is no hook setting (`-c "user.email=$E"`, in quotes) does not. Reading them (`git config core.hooksPath`, `--get`, `-l`, `--get-regexp`) passes. `git -c core.hooksPath=/dev/null` passes only on `worktree add`, `switch`, `checkout`, `clone`, `status`, `log`, `show`, `diff`, `rev-parse` and `ls-files`; `commit`, `push`, `merge`, `rebase`, `am`, `cherry-pick`, `pull` and another hooks path ask; a subcommand known only at run time passes unless a hook option other than `core.hooksPath=/dev/null` is spelled out before it (one behind a run-time word such as `--git-dir="$d"` or `$OPTS` is not seen) |
| Nested shell code | the program handed to a shell (`bash -c`, `sh -c`, `eval`, `nix-shell --run`, a heredoc it reads as its script, not one that is the input of a script file) is checked command by command; one the parser cannot read asks, valid forms included: zsh-only syntax (`**/*(.)`, `${(f)x}`), bash extglob, `<>`, `${ cmd; }`, and an unquoted `$` right before `;`, `)`, `/` or a pipe (`grep py$; …`; quoting it helps) |
| imp-permit | a Bash word naming `imp-permit`, `imp_permit`(`.py`) or `imp-permits` (case-insensitively, after quote removal and brace expansion such as `imp{-,_}permit`, including heredoc bodies and assigned values but not comments; the gate's own `imp_permit_gate*` files excepted), or a glob that may expand to one of those names (at least three literal characters besides a `.py` suffix: `imp-p????t`, `i*-p*t`, `imp*`), asks by position. A permit holds no secret, so reading one or the `imp_permit.py` source grants nothing; issuing or writing one does. The name or glob passes only as an argument of a read or list tool (`ls`, `tree`, `stat`, `file`, `du`, `wc`, `cat`, `head`, `tail`, `grep`, `rg`, `fd`, `find`) named bare or as `command <tool>` (not `./cat`, `PATH=. cat` or `env … cat`; `command -v NAME`/`-V` is a lookup and its names are read-only too, and neither makes the rest of the line non-read-only), that uses no run-a-program option (`find -exec/-ok`, `fd -x/-X`, `rg --pre`), is not inside `$(…)`/`<(…)` and holds none in that argument, writes to no file but `/dev/null`, duplicates onto no fd but 1 and 2, and pipes only into those tools or `sort` (without `-o`)/`uniq` (one operand at most)/`cut`/`tr`/`column`/`nl` (`ls imp*`, `rg -n imp_permit hooks/`, `cat ~/.local/state/agent-hooks/imp-permits/k.json` pass). No position is read-only in a command that defines a function, assigns a variable that changes what runs or loads (`PATH`, zsh `path`, `BASH_ENV`, `RIPGREP_CONFIG_PATH`, `IFS`, `LD_*`, the zsh hashes `commands[…]`/`functions[…]`/`aliases[…]`, bash `BASH_CMDS`/`BASH_ALIASES`, …), runs `set`/`shopt` beyond a safe form (`set -euo pipefail`, `set +x`, `shopt -s nullglob` are safe; `set -k` and history expansion are not), runs a builtin that rebinds or runs code that may (`exec`, `alias`, `hash`, `export`, `eval`, `trap`, `source`, `.`, `command` followed by anything but a read tool or `-v`/`-V`, zsh `noglob`, …) or a command named at run time, uses `${f:=x}`, `${a[0]:=x}` or `$_` in any form, or holds a backslash-newline inside a word; plain assignments such as `n=3` keep reads read-only. A heredoc on the read tool counts as a kept output; a brace group that expands to an option (`rg {--pre,python3}`) makes the read tool unchecked, while one that only adds operands (`cat hooks/{a,b}.py`) passes, and in a filter stage any brace group with several words asks; and `find -delete/-fprint*/-fls`, `tree -o`, `sort --o…` (any `--output` prefix), `fd -x`/`-X` in any short cluster (`-xmd5`, `-x=CMD`), `rg --pre` and `rg --hostname-bin` count as writing or running. As a command word, an operand of `python3`/`bash`/`source`/`.`/`xargs`, a `cp`/`mv`/`tee`/redirect target, a `for` list, `-c` code, a heredoc or an argument of any other tool it asks. `*`, `*.py`, `i*` or `???-??????` pass everywhere. Names built at run time and `find -regex` patterns are not recognised |
| Forced worktree removal | `git worktree remove --force` is denied with a pointer to the plain form, so git refuses when the worktree has local changes |
| Recursive `rm` | the agent-only `rm` (`bin/rm`) moves targets to `~/.Trash/agent-trash-<time>/<absolute path>`. Paths under `$TMPDIR` or starting with `/tmp/claude` (`/tmp/claude-501/…`), targets named `node_modules`, `.venv`, `target` or `__pycache__`, and anything inside a `node_modules`, `.venv` or `__pycache__` directory are deleted for real; only the resolved location counts (parent symlinks and `..` resolved as the kernel does), so a symlink in scratch or `node_modules` that leads into a project goes to the Trash. Every operand that climbs with `..`, and a symlink operand written with a trailing slash (which `rm` would follow into its target), goes to the Trash; a symlink operand moves as the link, leaving its target in place. Operands ending in `.` or `..` are refused as `rm` does, and so are `/`, `$HOME` and system roots; an operand under an ancestor moved in the same call is skipped; a failed move deletes nothing |

Prod names live in your own `${XDG_CONFIG_HOME:-~/.config}/agent-guard/prod-targets.toml`
(start from `prod-targets.example.toml`). A missing or invalid list makes every
Bash and MCP call ask.

## Boundary

Only static words in the visible command are classified, and only common entry
points are recognised; an unrecognised form passes. Text that merely mentions a
command does not match, but a command built at run time where the decision depends
on it asks. This guards against an honest agent drifting, not against deliberate
evasion: `/bin/rm`, scripts written to disk and run later, other languages, aliases
and dynamic executables are out of scope. A command the parser cannot read is left to
the Bashka plugin's guard, which denies it; nested code it cannot read asks (see the
table). A hook failure asks instead of crashing, so `onFailure: block` only applies when
the executable cannot start.

A double-quoted `bash -c` string whose variables the call writes once to literals is checked with the values filled in (and asks when that text no longer parses, or holds a `cd` that is neither a statement of its own nor the first of an `&&`/`||` list); any other run-time word in it asks "-c runs code built at run time".

Where a form is ambiguous the hook asks rather than guesses: a `cd` into a missing
directory, a repository named only at run time, a command behind `time` or `!` that the parser
cannot read.
Known gaps that remain by design: options of commands not listed above are not parsed for hidden
writes on prod hosts beyond the read-only list, cloud CLIs other than `aws` use a list of mutating
verbs, and prod is recognised only by the names in `prod-targets.toml` and the channels in the
table. Not read as commands: backticks in the data of an unquoted heredoc (`$(…)` there is), a
heredoc piped into a shell (`cat <<EOF | sh`), a here-string for one, what `xargs` puts into a
command from its input, `eval` and `trap` of text known only at run time, git behind `find -exec`,
and a line the parser joins to the one before where a `;` at its end does not help (Bashka denies
those). A function defined in one
branch counts as defined in the others too. `go run pkg@$V` and `git clone -c core.hooksPath=…`
pass, `cd "~/x"` is taken for `cd ~/x`, and commits that `git branch -f` or `git checkout -f` on a
detached HEAD leave behind stay only in the reflog.

## Install and setup

Install the plugin from the kura marketplace, then once per machine:

1. Install the parser packages (tree-sitter 0.27.0 and tree-sitter-bash 0.25.1, hash-locked,
   needs `uv`):

   ```sh
   python3 -IS <plugin dir>/hooks/_kura_run.py --setup-pydeps
   ```

   Until they exist the PreToolUse hook exits 2 naming this command, so every Bash call is blocked.
2. Copy the example target list and replace the placeholder names:

   ```sh
   mkdir -p ~/.config/agent-guard
   cp <plugin dir>/prod-targets.example.toml ~/.config/agent-guard/prod-targets.toml
   ```

   (`$XDG_CONFIG_HOME/agent-guard/` when that is set.)
3. Add `~/.Trash` to `sandbox.filesystem.allowWrite` so the `rm` move works in the sandbox.

Resolved at run time instead of at build time:

- `git` is the first `git` on `PATH` (real path), else `/usr/bin/git`. The Nix build used to pin
  one git; now the guard follows whatever git the session has, so a hostile `git` earlier on
  `PATH` is trusted. Snapshot commands run with `core.hooksPath=/dev/null`.
- `bin/` is the plugin's own directory, found from the real path of `session_start.py`.

## Ask explainer

The PreToolUse hook sets `explain = true`, so its command is `_kura_explain.py` (built from kura's
`lib/ask_explainer.py`) wrapping `pre_tool_use.py` (adapted from GGGODLIN/gggodlin-cc-harness, MIT,
see `hooks/LICENSE-gggodlin-cc-harness`). It runs the guard in the
same process through the kura runner's own functions and never changes a decision: allow, deny,
no output and every exit code pass through as they came. When the guard answers `ask` in Claude
Code, it appends a history-free reading of the call (what it does, what it touches, whether it
can be undone, where the words and the effect differ, risk) from
`claude -p --model haiku --safe-mode` to the dialog. The model call uses the session's provider
and credentials and costs one Haiku request per ask; it gives up after 12 seconds and then
leaves a one-line failure note. Under Grok the ask passes through unread; under Codex it has
already become a deny.

Secrets are masked by pattern before the prompt and the log line are built (secret-named
fields and flags, URL userinfo, Authorization credentials, `sk-`/`ghp_`-style tokens); a secret
under an innocent name can still reach the model. The last 500 readings are kept in
`~/.local/state/agent-hooks/ask-explainer.log` without secret values.

Turn it off, keeping the guard itself:

```sh
mkdir -p ~/.local/state/agent-hooks
touch ~/.local/state/agent-hooks/ask-explainer.disabled
```

## Agents and failure behaviour

- Claude Code: `ask` prompts even in `bypassPermissions`. The `rm` wrapper reaches Bash calls
  only because SessionStart writes `export PATH=...` to `$CLAUDE_ENV_FILE`, which only Claude Code
  provides; under Grok or Codex the wrapper is not on `PATH` and recursive `rm` is not moved to
  the Trash.
- Codex has no `ask`: the kura runner turns every ask of this hook into a deny.
- The generated `hooks.json` sets `onFailure: block` on the PreToolUse hook (kura's build adds it
  to every security gate). Claude Code 2.1.295+ and Codex then block the call when the hook cannot
  start, crashes or times out; Grok ignores the field and fails open, as do older Claude Code
  versions. A failure inside the check itself asks rather than crashes.

## Tests

```sh
for f in plugins/agent-guard/tests/test_*.py; do python3 -IS "$f"; done
```

The suites run the hooks as `hooks.json` starts them, with a copy of
`prod-targets.example.toml` as the target list and synthetic git repositories only. Their
root is under `~/.cache` (outside `/tmp/claude*`, which the agent `rm` treats as scratch).
They need the pydeps packages from step 1.
