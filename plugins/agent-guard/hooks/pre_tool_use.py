"""Ask before risky agent shell and MCP calls; snapshot git work before it is discarded.

Threat model: an honest agent that drifts while permissions run in bypass mode. Only
static words in the visible command are classified; an unrecognised form passes
unless the decision depends on it (then it asks). Not a shell interpreter, and no
defence against deliberate evasion: absolute /bin paths, scripts written to disk and
run later, other languages, aliases and dynamic executables are out of scope.
Bashka's own PreToolUse hook still denies unparseable commands and installer
pipelines; this hook stays silent on a command it cannot parse, and asks when only the code
nested in it (`bash -c`, `eval`, a heredoc fed to a shell) cannot be parsed.

Literal variables (substitute_literals): before the analysis the text is rewritten once, as if the
agent had typed the values out. A name has a known value when the text alone proves it: one
top-level, unconditional plain assignment (a statement of its own or the first element of a
`&&`/`||` list, not in the background and not a command prefix; `export R=…` and the other
declarations do not count) of one word made of [A-Za-z0-9_./@+:-] (a leading `~/` is HOME unless the
text assigns HOME), and no other spelling of the name in the text than `$NAME` and `${NAME}` after
it (`NAME=`, `read NAME` and `-vNAME` all count as mentions, and a `++` or `--` on either side of
the name anywhere in the text rules it out, so any builtin that can write it is seen). Names the
shell sets itself or ties to another (PWD, REPLY, match, path, BASH_*, ...) never count. The whole
call is left alone when this shell runs code from elsewhere (eval, source, `.`, also as the
arguments of a function that runs them), when a declaration or printf -v takes its name from an
expansion, when the parser misread the structure (a command named `}` or `do`, two lines joined into
one command) and when the text holds a space the parser skips and the shells take for part of a word
(a CR, a no-break or full-width space). A use is replaced when it is an argument, an assigned value
or a redirect target (never the command's name, see below; behind `time` the parser takes that for
an argument), and not: before the assignment, before `:`, `[`, a non-ASCII byte or a line continuation,
unquoted when the text mentions IFS or the word holds `{`, `}`, `~` or a following `<`/`>`, in a cd
that may not run or that a wrapper runs (in a branch or loop, backgrounded, `command cd`), in a word
whose own code holds such a cd or is misread (`bash -c "[ -d x ] && cd $R; …"`), or after the first
`<<` unless a line scan confirms every heredoc: it ends on the parser's line, its own line does not
go on below it (`<<EOF &&`), and any other `<<` is plain data. Everything else is analysed as before
and asks as before; nothing is tracked through branches, loops or functions. Not covered: a name
written by a word that only exists at run time (`read "$k"`). The same literal assigned again counts
as one assignment.

Commands named at run time (Shell.may_run): a command whose name is a variable (`$TF apply`,
`"${cmd[@]}"`), or the first argument of a function (`run "${cmd[@]}"`), is judged once more with
every value the text gives that variable, wherever it does, and one in a function that uses its
arguments (`run() { "$@"; }`, `$1`, `--sql="$1"`) with the arguments of each call, in every
definition it has by then. `shift` and `set --` are followed in the order they are written; one that
may not run (`[ "$1" = -v ] && shift`) leaves the arguments as they were and as they would be, and
both are judged. That only adds questions and snapshots: where the shell moves is still read from
the words as written. Not covered: a value that comes from a command (`TF=$(command -v terraform)`),
from the arguments (`local cmd=("$@")`), from another variable or a default (`TF=${TF:-terraform}`),
one set by element (`cmd[0]=terraform`) or by a builtin (`read`, `printf -v`), a loop variable, a
word with more to it (`$BIN/terraform`, `${TF:-terraform}`) or put together (`TF=terra; TF+=form`), arguments changed by `set` without `--`
in front (`set terraform apply`), a redirect target (`cat > "$1"`), more than the last 32 values of
a variable or the first 32 ways the arguments may be, a function handed its arguments by another
program (xargs).

Listing or printing a credential path (NAMES_ONLY: ls, stat, test, [, echo, printf) passes, unless
the output is fed to something other than a read or filter tool, is kept in a file, or becomes words
of another command (`ls ~/.ssh/id_* | xargs cat`, `ls … > keys`, `cat $(ls …)`).

Human-controlled switches (Claude settings.json/settings.local.json in the config dir or
any .claude dir, <config>/hooks/, the global state file .claude.json, ~/.local/state/
agent-hooks and read-image-shrink): a write asks. The state file is
$CLAUDE_CONFIG_DIR/.claude.json when that is set, else $HOME/.claude.json (where Claude
Code keeps it then) and ~/.claude/.claude.json. Write/Edit paths are normalised as the
tools do (leading `~`/`~/` with HOME, relative to the payload cwd, lexical normpath; same
rule as imp_permit_gate.tool_path). Every component compares case-folded, since APFS
ignores case. Bash writes are redirects (also on `exec 3> f`, `exec >f` and a command
named at run time), in-place editors, WRITE_ANY operands and copy destinations;
cp/mv/install/ln/rsync into a directory count the names they create there, and a
cp/rsync source ending in / or /. copies unknown names, which count as settings.json.
A cp/mv/install/ln source known only at run time counts as settings.json too, unless its
last component is spelled out (`$O/HEAD` creates HEAD); a variable that word-splits into
extra operands is deliberate evasion, out of scope.
Not covered: recursive copies of a directory whose own name lands it on a switch
(`cp -r tpl/.claude repo/`), writes from other languages or scripts. A read-write open
(`exec 3<> f`) does not parse in tree-sitter-bash, so it is Bashka's parse-failure deny,
not an ask here (in nested code it asks).

Moved from settings.json permissions.ask so the dialog can carry a reading (Claude Code shows
a hook's reason only when no ask rule matches too): sudo as any word of a command asks,
case-insensitively, also behind xargs, find -exec, env -S, noglob or `exec -a`, and so do su
and `osascript … with administrator privileges` (see Shell.privilege; `command -v sudo`,
which, echo and read tools that only mention it pass). Read of a credential path
(CREDENTIAL_PATHS minus CREDENTIAL_EXCEPTIONS) asks, so does the target of an input redirect
(`cat < ~/.aws/credentials`, also on a group, a loop or a redirect with no command), and so does a Grep whose search root
is inside one or above an existing one, or a Glob whose fixed prefix is inside one (see
credential_read). Paths compare lexically, as realpath and without the
/System/Volumes/Data firmlink, case-folded; human-controlled switch writes get the same
firmlink check.

Package runners (H9): one-shot runners (npx, bunx, pnpx, aubx, uvx, uv tool run, npm
exec/x, pnpm dlx, yarn dlx, bun/aube x, nix shell, nix run, mise exec/x with a backend)
pass when Claude Code runs the call inside its sandbox (sandboxed_claude: no
dangerouslyDisableSandbox, hook under Claude Code); the command they launch is then
checked like any other (`npx wrangler …`, `nix shell nixpkgs#x -c cmd`), with the
runner's own redirects (a heredoc fed to a launched or interactive shell is read as its
script), and a launch that cannot be told (a -c/--call/--shell-mode string in any
spelling, a run-time word, a nix flake with no attribute) asks. nix run's words after
the installable are the program's, with or without `--`; its program is the attribute's
main program (NIX_MAIN_PROGRAMS: awscli2 → aws, …); nix options after the installable
stay nix's until `--`. mise exec -c strings are checked; nix develop -c and nix-shell
--run commands (and a heredoc fed to their shell) are checked in every mode, without
treating the dev shell itself as a runner. npm/pnpm/yarn/bun create, npm init
<pkg> and uv run --with count as one-shot runners. Global options with values before a
subcommand (`pnpm --filter web add`, `nix --option a b run`, `mise -C dir x`) are
skipped to find it. Outside the sandbox, and under Codex, Grok Build or pi, they ask.
dangerouslyDisableSandbox counts only while the sandbox is on: it is ignored when no settings
file turns sandbox.enabled on (sandbox_switched_off: the config dir's settings.json, the managed
files, and .claude/settings[.local].json of $CLAUDE_PROJECT_DIR, the payload cwd, their
ancestors up to the first .git (none without one) and a worktree's main checkout); a file that
says true, or exists
and cannot be read or parsed, keeps it on. --settings, MDM and server-managed settings cannot be
seen. With the sandbox off nothing contains what a runner fetches; it passes all the same, by the
owner's choice. A runner called only for --version/--help passes; `go run mod@<exact version>` counts as a
one-shot runner. Installs that persist (npm -g, pnpm/yarn/bun add, brew, pip, uv add, pipx, cargo, go install, gem, nix profile, nix-env -i, mise use/install
with a backend) always ask. The sandbox is the containment: writes stay in its allowlist,
credentials stay hidden, network goes through its proxy. A malicious package can still
read and change the working directory; that is the accepted trade.

imp-permit: a word naming imp-permit, imp_permit(.py) or imp-permits
(case-insensitive, after quote removal and brace expansion; the gate's own
imp_permit_gate* files excepted), or a glob that may expand to one of them with at least
three literal characters besides a .py suffix (`imp-p????t`, `i*-p*t`, `imp*`), asks by
position. A permit holds no secret (its file name hashes session, repo and target), so
reading one or the imp_permit.py source grants nothing; issuing or writing one does. The
name or glob passes only as an argument of a read or list tool
(READ_TOOLS: ls, tree, stat, file, du, wc, cat, head, tail, grep/egrep/fgrep, rg, fd,
find) named bare or as `command <tool>` (not `./cat`, not behind an assignment or wrapper
such as `PATH=. cat` or `env … cat`; `command -v|-V NAME` is a lookup whose names are
read-only too), that uses no run-a-program option (find -exec/-ok, fd -x/-X, rg
--pre), sits in no $(…) or <(…) and holds none in that argument (`ls $(imp-p????t …)`
runs it), writes to no file but /dev/null, duplicates onto no fd but 1 and 2, and pipes
only into READ_TOOLS or text filters (sort without -o, uniq with at most one operand,
cut, tr, column, nl). Everywhere else it asks: command word, operand of
python3/bash/source/., xargs, cp/mv/tee/redirect targets, for-loop lists, -c code,
heredocs, and arguments of every tool not listed (unknown counts as executed). Reading
or listing never issues a permit; `cat imp-p????t > p`, `… >&3`, `| sort -o p` and
`| uniq - p` copy one, so a kept output asks. Globs with fewer literals (`???-??????`,
`i*`), find -regex patterns and names built at run time pass.

A command with no read-only positions at all: one that defines a function, assigns a
variable that changes what runs or loads (PATH, path, fpath, CDPATH, BASH_ENV, ENV,
RIPGREP_CONFIG_PATH, IFS, PS4, PROMPT_COMMAND, BASH_FUNC_*, LD_*, DYLD_*, and the zsh
hashes commands/functions/aliases/galiases/saliases/dis_* or bash BASH_CMDS/BASH_ALIASES),
runs set or shopt beyond a safe form (set -e/-u/-x/-v/-C clusters and -o errexit, nounset,
pipefail, xtrace, verbose, noclobber; shopt -s/-u nullglob, failglob, globstar, dotglob,
nocaseglob, extglob; set -k and history expansion are not), runs a builtin
that rebinds or runs code that may (exec, alias, unalias, hash, enable, builtin, export,
declare, typeset, local, readonly, unset, eval, trap, source, ., command followed by
anything but a READ_TOOLS name or -v/-V, zsh noglob) or a
command named at run time, uses an assigning expansion (`${f:=x}`, `${a[0]:=x}`) or `$_`
in any form (`${_}`, `${_%.py}`), or holds a backslash-newline inside a word (tree-sitter
splits the word there; one at the end of a line is fine). `set -euo pipefail` and plain
assignments (`n=3`) keep reads read-only. A heredoc on a read tool counts as a kept
output, since tree-sitter hangs a following pipeline under it. A brace group in a read
tool's argument that expands to an option (`rg {--pre,python3}`) makes it unchecked,
while one that only adds operands (`cat hooks/{a,b}.py`) reads more files; in a filter
stage any brace group that expands to several words (`sort {-o,f}`, `uniq {a,b}`) asks. find -delete/-fprint*/-fls,
tree -o and sort --o… (any --output prefix) write; fd -x/-X in any short cluster (-xmd5,
-x=CMD), rg --pre and --hostname-bin run a program.

Help and version calls: on a prod host, a bare program given only --help or --version
(`otelcol-contrib --version`) is read-only. -V is not (verbose or verify for many tools;
sh/dash/zsh -V still run stdin), and a path-named program, a shell, a power or service
tool (reboot, shutdown, systemctl, …), a name with a rollout word (deploy, release, …) or
an action word (restart, cleanup, purge, backup, restore, …) may ignore its flags and
keeps the check. A secret-reading form (`sops decrypt`) given --help plus bare words only
(`sops decrypt --help`) passes; --version or -V does not (`sops decrypt FILE --version`
still reads FILE), nor does any other flag, a run-time word or an operand with a dot or
slash. The macOS `security` keychain reads get no such exception.

Cloud permit: a JSON file in <state>/agent-hooks/agent-guard-permits/ (PERMITS) lets `gcloud`
changes in named non-production projects pass for a few hours: {"tool": "gcloud", "projects":
[ids], "expires": ISO-8601 with offset, "note": text}. The authorisation is a write the owner
approved: a Write, Edit or MultiEdit there asks (the dialog names the projects and the
effective end time; for an Edit it says the window restarts), any Bash call whose text holds
`agent-guard-permits` asks (case-insensitive, no read-only exception; the permit dialog is
for paths that really lie inside the directory, as given or resolved), and the whole
agent-hooks directory above it is a switch directory, compared as given and with symlinks
resolved on both sides, also when XDG_STATE_HOME moves it. A Bash write whose target is built
at run time is not seen unless the call names the directory (deliberate evasion otherwise).
A permit counts only while mtime <= now < min(expires, mtime + 8 h) (the cap is fixed), and
only when the file is a regular file opened without following a link, link count 1, owned by
the effective uid, not group/world writable, at most 16 KiB, in a directory with the same
ownership and mode that is not a symlink, with exactly those keys, 1 to 16 project ids and an
aware `expires`; at most 32 files are read; any problem, and a relative PERMITS, means no
permit (the call asks as before). A file ignored for owner, mode or link-count reasons is
named in the cloud ask. The directory is read only for a call that has a gcloud cloud ask.

Coverage is closed: a Claude Code Bash call passes when every ask it raised is a gcloud cloud
ask that is covered. A gcloud command is covered only when (G1) the hook has read all of it: a
strict lexer (gcloud_read) starts at the command's first byte and runs over the call's text by
the shell's rule to the command's real end (an unquoted `;`, `|`, `&` that is no redirect, `)`,
comment, newline or the end), whatever the parser hung a redirect on, and finds nothing but plain
words (letters, digits and `_@%+=:,./^-`, single-quoted runs of any characters, double-quoted runs
without $, backtick or backslash), blanks or a backslash-newline between words, and redirects
(`>`, `>>`, `2>&1`, `&>`, `< file`, `<<< 'text'`, `<<WORD`); its words equal the parser's, the
command word is exactly `gcloud` (no assignment prefix, no wrapper, no path), no word is `--`
(quoted or not), the call holds neither CLOUDSDK_ nor a definition or alias of gcloud, and no
gcloud command of the call has the word `auth` or `config`; a word after a redirect is read as part of the command and checked like the rest, but
it keeps the command from being covered (the agent is told to put redirects last);
(G2) before the command path only --project, --quiet, -q, --format and --verbosity appear, then
an optional alpha or beta and a path and verb from PERMIT_TABLE, each row checked against the GA
gcloud SDK source (the command exists and its resource belongs to the one project --project
names; an alpha or beta spelling that does not exist is left to gcloud to reject); (G3) every
word that starts with `-` is -q or --name with name in PERMIT_FLAGS, a closed list (read on the
decoded words, so `--acc'ount'` is --account); a name is on it only when no table row lets it
open a resource to the internet, change who may use it, name another project, or take a file
that changes settings or a policy; no text holds `://`, pkg.dev/, gcr.io/, allUsers or allAuthenticatedUsers, no
organizations/, folders/, billingAccounts/ or namespaces/ starts a path (`/var/folders/x`
passes), no part of a word split at `= , :` is a credential path or a switch (a relative part
is joined to the tracked directory; with it unknown, neither a part that looks like a path nor a
relative file in a flag's value is trusted), `projects/` is followed only by the permitted id, and
exactly one word is `--project` or starts with `--project=`, giving an id a live permit lists; (G4)
no prod target value matches the call's text, with or without its quotes (a value without
glob characters as a case-insensitive substring bounded by non-alphanumerics, a glob against every
run of `[A-Za-z0-9._-]` and its parts split on `- _ .`). Anything that opens a resource to the
internet or changes who may use it stays uncovered. Any other ask in the call keeps the whole
dialog. With a live permit a gcloud call
whose only failures are words known only at run time, words after a redirect or a --project that
is missing, repeated or not literal (its path in the table, nothing hitting G3 or G4) is denied
with an instruction to write every value literally, put redirects last and resend (the message
lists the projects the live permit covers and says to keep secrets in a --...-file or a pipe),
so a background agent is not left waiting; a word with $HOME in it counts as a run-time word
there; anything else asks as before, and without a live permit (or under Codex, Grok Build,
pi) nothing is denied. A live permit is not used at all when the hook did not read the whole
call as the shell does (`_reliable_end` stops before the end of the text, or `_misread`
holds for a node): the asks stay, nothing is denied; nor when the target list has no
`values`. A permit file counts only when permit_verdict says so (the name ends in `.json`,
directly in the directory, at most 16 KiB, UTF-8 without a byte order mark, the keys, projects
and expiry, the window), and of the files only the 32 newest by mtime are read; the dialog for a
write gives that same verdict ("will have no effect: ...") and names listed projects that
match the production list. Each pass appends a line per covered command (permit
file, project, command path and verb, never a flag or a value) to permits.log (refusing a
symlink or non-regular file; a failed write changes nothing). Non-promises: a permit does not stop a new VM or service from getting a
public address by gcloud's defaults; a value may still refer to another project's image,
bucket or Cloud SQL connection (the changed resource is in the permitted project; only
`projects/<id>`, URLs and --project are checked); the
environment gcloud runs in (its account, an impersonation setting in its configuration, HOME,
a file sourced earlier in the call) is not checked; approving the Write is consent, not proof
the commands do what the note says; a permit is multi-use inside its window and not bound to a
session, by the owner's choice; a command whose verb is a run-time word raises no cloud ask
and so passes as it always did; writing a permit from another language, or rewriting a file
through a second hard link and removing the link, is deliberate evasion, out of scope like the
rest of this hook. Lifecycle: create = an approved Write; change = an approved Edit; revoke =
delete the file (an asked write for the agent) or wait for expiry.
"""

import time

STARTED = time.monotonic()

import collections
import contextlib
import fnmatch
import functools
import itertools
import json
import os
import posixpath
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import tomllib
from datetime import datetime

# The runner starts Python with -I, which leaves the script's directory out of sys.path.
sys.path.append(os.path.dirname(os.path.realpath(__file__)))
# No __pycache__ in the plugin's directory.
sys.dont_write_bytecode, _kept = True, sys.dont_write_bytecode
from _kura_shell import readable

sys.dont_write_bytecode = _kept

TOTAL_SECONDS = 8.0
MAX_BYTES = 1024 * 1024
MAX_NESTING = 4
# How many values of a variable, and ways the arguments of a function may be, are judged.
MAX_KNOWN = 32
MAX_PLACES = 24
# Words that open a compound command. Behind `time` and `!` the parser takes them, and what
# follows, for plain words.
OPENERS = frozenset(b"{ if for while until".split())
LOOPS = frozenset("for_statement c_style_for_statement while_statement".split())
GROUPS = LOOPS | {"compound_statement", "if_statement"}
HOME = os.environ.get("HOME", "")
# The prod name list is user configuration, not part of the plugin: see
# prod-targets.example.toml next to this plugin's README.
TARGETS = os.path.join(
    os.environ.get("XDG_CONFIG_HOME") or os.path.join(HOME, ".config"),
    "agent-guard",
    "prod-targets.toml",
)
# git comes from PATH at run time (real path, so a shim symlink cannot be swapped under a
# running check), else /usr/bin/git. Trade-off: the former Nix build pinned one git; PATH
# resolution follows whatever git the session has, including a hostile one earlier on PATH.
# Snapshot calls also run with core.hooksPath=/dev/null.
GIT = os.path.realpath(shutil.which("git") or "/usr/bin/git")
STATE = os.path.join(
    os.environ.get("XDG_STATE_HOME") or os.path.join(HOME, ".local/state"),
    "agent-guard",
)

# Cloud permits live in agent-hooks/agent-guard-permits under the state home; the whole
# agent-hooks directory above them is a switch directory (human_switch), also when
# XDG_STATE_HOME moves it away from the default SWITCH_DIRS root.
PERMITS_ROOT = os.path.join(
    os.environ.get("XDG_STATE_HOME") or os.path.join(HOME, ".local/state"), "agent-hooks"
)
PERMITS = os.path.join(PERMITS_ROOT, "agent-guard-permits")
PERMIT_KEYS = {"tool", "projects", "expires", "note"}
PERMIT_PROJECT = re.compile(r"[a-z][a-z0-9-]{4,28}[a-z0-9]")
PERMIT_MAX_FILES = 32
PERMIT_MAX_LISTED = 4096
PERMIT_MAX_BYTES = 16 * 1024
PERMIT_MAX_PROJECTS = 16
PERMIT_MAX_SECONDS = 8 * 3600
PERMIT_DENY = (
    "a cloud permit is active, but this gcloud command cannot be matched to it: write every "
    "value of the gcloud command literally, including --project <id> written exactly once, "
    "without variables, "
    "$(...) or globs, and put redirects after the last word of the command. If a value is "
    "only known at run time, get it first with a separate "
    "read-only call; put a secret in a --...-file or a pipe, not in the command. The live "
    "permit covers: {projects}. Fill in the project you actually mean to change; a project "
    "the permit does not list is asked about as before."
)
# The only gcloud command paths a permit can cover: path -> verbs. Every row was checked
# against the gcloud SDK source (surface/): the command exists and its resource belongs to
# the one project --project names.
PERMIT_TABLE = {
    ("compute", "instances"): "create delete start stop reset",
    ("compute", "instance-templates"): "create delete",
    ("compute", "addresses"): "create delete",
    ("compute", "networks"): "create delete",
    ("compute", "networks", "subnets"): "create delete update",
    ("compute", "networks", "peerings"): "delete",
    ("compute", "ssl-policies"): "create delete update",
    ("compute", "url-maps"): "create delete",
    ("compute", "target-http-proxies"): "create delete",
    ("compute", "target-https-proxies"): "create delete",
    ("compute", "backend-services"): "create delete update",
    ("compute", "health-checks"): "delete",
    ("compute", "health-checks", "create"): "http https http2 tcp ssl grpc",
    ("compute", "routers"): "create delete",
    ("compute", "disks"): "create delete",
    ("compute", "snapshots"): "create delete",
    ("container", "clusters"): "create create-auto delete update resize upgrade",
    ("container", "node-pools"): "create delete update",
    ("sql", "instances"): "create delete patch restart",
    ("run", "services"): "delete update",
    ("run", "jobs"): "delete update execute",
    ("secrets",): "create delete",
    ("secrets", "versions"): "add disable enable destroy",
    ("privateca", "pools"): "create delete",
    ("privateca", "roots"): "create delete disable enable",
    ("privateca", "subordinates"): "create delete disable enable",
    ("privateca", "certificates"): "create",
    ("certificate-manager", "certificates"): "create delete update",
    ("certificate-manager", "trust-configs"): "delete update",
    ("certificate-manager", "issuance-configs"): "create delete",
    ("certificate-manager", "maps"): "create delete update",
    ("certificate-manager", "maps", "entries"): "delete update",
    ("dns", "managed-zones"): "delete update",
    ("dns", "response-policies"): "create delete update",
    ("dns", "response-policies", "rules"): "create delete update",
    ("logging", "metrics"): "delete update",
    ("logging", "buckets"): "create delete update",
    ("monitoring", "policies"): "delete",
    ("services",): "enable",
    ("network-connectivity", "internal-ranges"): "create delete update",
}
# Flags allowed before the command path, and the ones of them that take a value.
PERMIT_PRE_VALUES = {"--project", "--format", "--verbosity"}
# The only flags a covered command may carry (names without the dashes; --no-x forms are
# listed one by one), besides -q. Every other word that starts with `-` makes it hard. A name
# stays out when in any table row it can reach the internet, change an identity, a role or an
# access policy, or name another project, or when its value is a file that changes settings
# or a policy.
PERMIT_FLAGS = frozenset(
    """project quiet format verbosity async location locations region zone global labels
    description network subnet subnetwork subnet-mode range secondary-range
    remove-secondary-ranges purpose role prefix-length network-tier
    enable-private-ip-google-access cluster-secondary-range-name services-secondary-range-name
    machine-type image-family boot-disk-size boot-disk-type no-address no-service-account
    no-scopes num-nodes release-channel enable-secret-manager enable-secret-manager-rotation
    secret-manager-rotation-interval database-version edition tier storage-size no-assign-ip
    no-backup backup-start-time no-deletion-protection data-file replication-policy pool
    ca-pool issuer-pool issuer-location issuance-config validity lifetime
    rotation-window-percentage key-algorithm subject dns-san key-usages extended-key-usages
    max-chain-length auto-enable csr generate-key key-output-file cert-output-file
    certificate-file private-key-file skip-grace-period ignore-active-certificates
    ignore-dependent-resources domains profile min-tls-version default-service url-map
    url-map-region response-policy type ttl dns-name retention-days args
    command memory cpu timeout tasks max-retries min-instances max-instances concurrency
    set-env-vars update-env-vars remove-env-vars no-traffic wait
    """.split()
)
# A file named from the directory the shell is in: it may be any file when that is not known.
PERMIT_RELATIVE_FILE = re.compile(r"(?m)^--(?:csr|[a-z-]+-file)[=\n](?!-$)[^/]", re.IGNORECASE)
PERMIT_RELATIVE_INPUT = re.compile(r"(?<!<)<\s*[^<&(/\s]")
PERMIT_QUOTES = re.compile(r"\\\n?|\$?['\"]")
# A scope named by resource, when not the tail of a longer path (/var/folders/...).
PERMIT_SCOPE_NAME = re.compile(r"(?<![a-z0-9_/-])(?:organizations|folders|billingaccounts|namespaces)/")
# Words that name another scope or open access, whichever flag carries them.
PERMIT_FORBIDDEN_TEXT = (
    "://",
    "pkg.dev/",
    "gcr.io/",
    "allusers",
    "allauthenticatedusers",
)

SHELLS = {"bash", "sh", "dash", "zsh", "ksh"}
WRAPPERS = {
    "env",
    "command",
    "sudo",
    "nohup",
    "time",
    "gtime",
    "timeout",
    "nice",
    "stdbuf",
    "exec",
}
WRAPPER_OPERANDS = {
    "env": {"-u", "--unset", "-C", "--chdir"},
    "sudo": {
        "-u",
        "--user",
        "-g",
        "--group",
        "-h",
        "--host",
        "-p",
        "--prompt",
        "-C",
        "-T",
        "-D",
        "--chdir",
    },
    "timeout": {"-s", "--signal", "-k", "--kill-after"},
    "nice": {"-n", "--adjustment"},
    "stdbuf": {"-i", "-o", "-e"},
    # GNU time (/usr/bin/time, gtime): -o FILE and -f FORMAT take a value.
    "time": {"-o", "--output", "-f", "--format"},
    "gtime": {"-o", "--output", "-f", "--format"},
}
# The first positional of timeout is the duration, not the command.
POSITIONAL_PREFIX = {"timeout": 1}

SSH_VALUE_OPTIONS = set("BbcDEeFIiJLlmOoPpQRSWw")
SCP_VALUE_OPTIONS = set("cFiJloPS")

READ_PREFIXES = (
    "list",
    "get",
    "read",
    "describe",
    "search",
    "show",
    "view",
    "find",
    "count",
    "status",
    "explain",
    "fetch",
)
READ_VERBS = {
    "list",
    "ls",
    "describe",
    "get",
    "info",
    "show",
    "read",
    "search",
    "view",
    "cat",
    "help",
    "version",
    "explain",
    "plan",
    "validate",
    "output",
    "whoami",
    "status",
    "lookup",
    "print-settings",
}
MUTATE_VERB = re.compile(
    r"(create|delete|update|patch|deploy|apply|destroy|import|remove|add|set|unset|"
    r"reset|start|stop|restart|resize|rollback|enable|disable|attach|detach|move|"
    r"rename|replace|put|insert|modify|terminate|cancel|revoke|grant|purge|undelete|"
    r"restore|upgrade|scale|promote|failover|send|trash|edit|write|upload|ssh|scp|"
    r"reboot|suspend|resume|abandon|rollout|execute|submit|cp|mv|rm|rsync|mb|rb|"
    r"publish|invoke|call|acknowledge|seek)([-_].*)?"
)
AWS_READ_PREFIXES = (
    "describe-",
    "count-",
    "get-",
    "list-",
    "head-",
    "search-",
    "lookup-",
    "batch-get-",
    "validate-",
    "estimate-",
    "simulate-",
    "test-",
    "check-",
    "preview-",
    "detect-",
    "filter-",
    "select-",
    "view-",
)
AWS_READ_OPERATIONS = {"help", "wait", "tail", "ls", "scan", "query", "list", "get"}
AWS_GLOBAL_VALUES = {
    "--profile",
    "--region",
    "--output",
    "--endpoint-url",
    "--query",
    "--cli-input-json",
    "--cli-input-yaml",
    "--color",
    "--ca-bundle",
    "--cli-read-timeout",
    "--cli-connect-timeout",
    "--cli-binary-format",
}
# Secret reads among the aws read operations, asked as credential reads.
AWS_SECRET_OPERATIONS = {"get-secret-value", "get-login-password", "get-session-token"}
TF_WRITE = {"apply", "destroy", "import", "taint", "untaint", "force-unlock", "refresh"}
TF_STATE_WRITE = {"mv", "rm", "push", "replace-provider"}
# cf command families whose every changing command takes --dry-run (cf 1.4.0).
CF_DRY_RUN = {"accounts", "addressing", "dns", "iam", "rulesets", "ssl", "zones"}
# Tools that show the name, size or date of a path they are given, never what is in it.
NAMES_ONLY = {"ls", "stat", "test", "[", "echo", "printf"}
CLOUD_VERB_FIRST = {"gcloud", "gsutil", "bq", "az", "cf", "gws"}
CLOUD_API = re.compile(
    r"(^|[/@.])(api\.cloudflare\.com|[a-z0-9-]+\.googleapis\.com|"
    r"[a-z0-9.-]*amazonaws\.com|management\.azure\.com)([/:]|$)"
)
CURL_WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
CURL_DATA = (
    "-d",
    "--data",
    "--data-raw",
    "--data-binary",
    "--data-urlencode",
    "--json",
    "-F",
    "--form",
    "--form-string",
    "-T",
    "--upload-file",
)

# curl options whose value is sent or printed, never a URL.
CURL_TEXT = {
    *CURL_DATA,
    "-H",
    "--header",
    "-A",
    "--user-agent",
    "-e",
    "--referer",
    "-b",
    "--cookie",
    "-u",
    "--user",
    "-w",
    "--write-out",
}

RUNNERS = {"just", "make", "task"}
DEPLOY_ACTIONS = {
    "deploy",
    "release",
    "publish",
    "apply",
    "push",
    "rollout",
    "migrate",
    "install",
    "up",
    "upgrade",
    "provision",
    "destroy",
    "rollback",
}
SCRIPT_RUNNERS = {"npm", "pnpm", "bun", "aube", "yarn"}
PROD_OPTIONS = {
    "--env",
    "--environment",
    "--stage",
    "--target",
    "--profile",
    "--context",
}
PROD_ASSIGNMENT = re.compile(
    r"(.*_)?(ENV|ENVIRONMENT|STAGE|TARGET|PROFILE)", re.IGNORECASE
)

CREDENTIAL_PATHS = [
    "~/.config/gcloud",
    "~/.kube",
    "~/.config/sops-nix",
    "~/.config/age",
    "~/.aws",
    "~/.docker/config.json",
    "~/.netrc",
    "~/.config/gh/hosts.yml",
    "~/.npmrc",
    "~/.pypirc",
    "~/.ssh",
    "~/.vault-token",
    "~/.azure",
    "~/.git-credentials",
    "~/.config/claude/.credentials.json",
    "~/.claude/.credentials.json",
]
# Readable inside the Claude Code sandbox on purpose (sandbox.filesystem.allowRead).
CREDENTIAL_EXCEPTIONS = [
    "~/.ssh/config",
    "~/.ssh/config.d",
    "~/.ssh/override_config",
    "~/.ssh/known_hosts",
    "~/.ssh/id_ed25519.pub",
]
# Human-controlled switches: Claude settings (permissions, hook registration, sandbox)
# and the hooks' off switches. Writing them asks, so an agent cannot widen its own
# limits without the user seeing it.
SETTINGS_NAMES = {"settings.json", "settings.local.json"}
SWITCH_DIRS = ["~/.local/state/agent-hooks", "~/.local/state/read-image-shrink"]
EDIT_TOOLS = {"Edit", "Write", "MultiEdit", "NotebookEdit"}
WRITE_REDIRECTS = {">", ">>", ">|", "&>", "&>>", "<>"}
# Input redirects: the command reads the file as it would read a word naming it.
READ_REDIRECTS = {"<"}
# Any operand may be written (rm, chmod, sed -i ...); for these only the destination.
WRITE_ANY = {
    "rm",
    "unlink",
    "touch",
    "truncate",
    "chmod",
    "chown",
    "tee",
    "mv",
    "rmdir",
    "sponge",
}
WRITE_LAST = {"cp", "install", "ln", "rsync"}
# A directory destination receives the sources under their own names.
COPY_INTO_DIRECTORY = {"cp", "mv", "install", "ln", "rsync"}
# A source ending in / (or /.) copies the directory's contents, whose names are unknown.
COPY_CONTENTS = {"cp", "rsync"}
IN_PLACE = {"sed", "perl", "gsed", "yq"}
# Git settings that decide which hooks run, and environment that replaces git config.
HOOK_KEYS = ("core.hookspath", "hook.")
GIT_CONFIG_ENV = (
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_CONFIG_NOSYSTEM",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_PARAMETERS",
)
HOOKED = {"push", "commit", "merge", "rebase", "am"}
# git options whose next word is their value, so a run-time word after one is no subcommand.
GIT_VALUE_OPTIONS = {"-c", "-C", "--config-env", "--git-dir", "--work-tree", "--namespace"}
# Subcommands that run no commit-side or push-side hook (worktree add is checked apart).
HOOK_FREE = {
    "switch",
    "checkout",
    "clone",
    "status",
    "log",
    "show",
    "diff",
    "rev-parse",
    "ls-files",
}
# git config: options and subcommands that only print settings, the options that leave
# `git config KEY` a plain lookup, and those whose next word is their value.
GIT_CONFIG_READS = {
    "get",
    "list",
    "--get",
    "--get-all",
    "--get-regexp",
    "--list",
    "-l",
}
GIT_CONFIG_PLAIN_FLAGS = {
    "--global",
    "--local",
    "--system",
    "--worktree",
    "--show-origin",
    "--show-scope",
    "-z",
    "--null",
    "--includes",
    "--no-includes",
}
GIT_CONFIG_VALUE_OPTIONS = {
    "-f",
    "--file",
    "--blob",
    "-t",
    "--type",
    "--default",
    "--comment",
    "--value",
    "--url",
}
# Name tokens that mark an MCP tool as changing state even after a read verb
# (find_and_replace, getOrCreateUser).
MCP_WRITE_TOKENS = {
    "create",
    "update",
    "delete",
    "remove",
    "replace",
    "set",
    "write",
    "insert",
    "put",
    "add",
    "upsert",
    "send",
    "apply",
    "run",
    "exec",
    "execute",
    "drop",
    "truncate",
    "modify",
    "patch",
    "post",
    "publish",
    "deploy",
    "move",
    "rename",
    "grant",
    "revoke",
    "kill",
    "stop",
    "start",
    "restart",
    "reset",
    "purge",
    "trash",
}
# Build commands whose --target names a build stage or platform, not an environment.
BUILD_TARGET_COMMANDS = {"docker", "podman", "buildah", "nerdctl", "cargo", "rustup"}

# Remote commands treated as read-only on a prod host; everything else asks.
REMOTE_READ = {
    "cat",
    "ls",
    "head",
    "tail",
    "grep",
    "egrep",
    "fgrep",
    "rg",
    "wc",
    "stat",
    "file",
    "df",
    "du",
    "free",
    "uptime",
    "uname",
    "id",
    "whoami",
    "ps",
    "pgrep",
    "ss",
    "netstat",
    "lsblk",
    "lscpu",
    "lsof",
    "cut",
    "tr",
    "jq",
    "echo",
    "printf",
    "true",
    "false",
    "test",
    "[",
    "which",
    "type",
    "readlink",
    "realpath",
    "basename",
    "dirname",
    "pwd",
    "cd",
    "sleep",
    "sha256sum",
    "sha1sum",
    "md5sum",
    "nproc",
    "getent",
    "dig",
    "nslookup",
    "host",
    "ping",
    "column",
    "diff",
    "cmp",
    "comm",
    "hexdump",
    "od",
    "tac",
    "nl",
    "fold",
    "paste",
    "join",
    "seq",
    "last",
    "w",
    "who",
    "vmstat",
    "iostat",
    "top",
    "set",
    "shopt",
    "exit",
    "return",
    "break",
    "continue",
    "wait",
    "read",
    ":",
    "export",
    "local",
    "declare",
    "typeset",
    "unset",
    "zcat",
    "zgrep",
    "less",
    "more",
    "findmnt",
    "blkid",
    "lsmod",
}
# awk programs that run commands or write through redirects or pipes.
AWK_WRITE = re.compile(r"system\s*\(|\|\s*getline|\b(print|printf)\b[^;}]*[>|]")
# Global options of verb-first cloud CLIs whose next word is a value, not a verb.
CLOUD_VALUE_OPTIONS = {
    "--project",
    "--account",
    "--configuration",
    "--format",
    "--region",
    "--zone",
    "--location",
    "--impersonate-service-account",
    "--billing-project",
    "--verbosity",
    "--flags-file",
    "--filter",
    "--sort-by",
    "--limit",
    "--page-size",
    "--subscription",
    "--resource-group",
    "--output",
    "--query",
    "--name",
    "-g",
    "-o",
    "-n",
    "-l",
}
GIT_CLONE_VALUES = {
    "--branch",
    "--origin",
    "--depth",
    "--config",
    "--reference",
    "--separate-git-dir",
    "--template",
    "--jobs",
    "--filter",
    "--shallow-since",
    "--shallow-exclude",
    "--upload-pack",
    "--server-option",
    "--bundle-uri",
}
GIT_INIT_VALUES = {
    "--template",
    "--separate-git-dir",
    "--object-format",
    "--initial-branch",
    "--shared",
}
RSYNC_SHORT_VALUES = set("efTBM")
RSYNC_LONG_VALUES = {
    "--exclude",
    "--include",
    "--filter",
    "--exclude-from",
    "--include-from",
    "--files-from",
    "--rsh",
    "--rsync-path",
    "--log-file",
    "--log-file-format",
    "--backup-dir",
    "--suffix",
    "--chmod",
    "--chown",
    "--usermap",
    "--groupmap",
    "--partial-dir",
    "--temp-dir",
    "--compare-dest",
    "--copy-dest",
    "--link-dest",
    "--timeout",
    "--contimeout",
    "--port",
    "--address",
    "--bwlimit",
    "--max-size",
    "--min-size",
    "--max-delete",
    "--out-format",
    "--password-file",
    "--info",
    "--debug",
    "--block-size",
    "--remote-option",
    "--sockopts",
    "--modify-window",
    "--skip-compress",
    "--iconv",
    "--checksum-choice",
    "--compress-choice",
    "--compress-level",
    "--max-alloc",
    "--outbuf",
    "--stop-after",
    "--stop-at",
    "--write-batch",
    "--only-write-batch",
    "--read-batch",
    "--protocol",
}
# A -c script that is built at run time, so it cannot be checked.
DYNAMIC = object()


class Decisions:
    def __init__(self):
        self.asks = []
        self.denies = []
        self.discards = []
        # One record per gcloud cloud ask (Shell.cloud, settle_cloud).
        self.clouds = []
        # A gcloud command of the call has the word auth or config (it may switch identity).
        self.identity = False

    def ask(self, reason):
        if reason not in self.asks:
            self.asks.append(reason)

    def ask_cloud(self, reason, record):
        self.ask(reason)
        self.clouds.append({**record, "reason": reason})

    def deny(self, reason):
        if reason not in self.denies:
            self.denies.append(reason)


def claude_dir():
    configured = os.environ.get("CLAUDE_CONFIG_DIR") or os.path.join(HOME, ".claude")
    return os.path.realpath(expand_home(configured))


def claude_state_files():
    """Claude Code's global state file (MCP servers, project trust), case-folded.

    With CLAUDE_CONFIG_DIR set it is <config>/.claude.json; unset, Claude Code keeps it
    at $HOME/.claude.json, outside ~/.claude/, and ~/.claude/.claude.json stays covered
    as before."""
    files = {f"{claude_dir()}/.claude.json".casefold()}
    if not os.environ.get("CLAUDE_CONFIG_DIR") and HOME:
        for home in {posixpath.normpath(HOME), os.path.realpath(HOME)}:
            files.add(posixpath.join(home, ".claude.json").casefold())
    return files


FILE_READ_TOOLS = {"Read", "Grep", "Glob"}
# command -v, -V, -pv, -pV: look a name up without running it.
SHORT_LOOKUP = re.compile(r"-p?[vV]")
# Programs besides sudo that run a command as another user (privilege).
ROOT_TOOLS = {"su", "doas", "pkexec", "run0"}
# Wrappers unwrap() does not strip: their first non-option word is the program.
EXTRA_WRAPPERS = {"noglob", "nocorrect", "builtin", "exec", "command", "nohup"}
# Commands that run a command line given as their arguments, with options and operands
# too varied to parse: any argument may be the program.
LAUNCHERS = {
    "chronic",
    "caffeinate",
    "script",
    "watch",
    "parallel",
    "arch",
    "gtimeout",
    "coproc",
    "ionice",
    "taskpolicy",
    "flock",
    "unbuffer",
    "sandbox-exec",
    "setsid",
    "gnice",
    "direnv",
    "hyperfine",
}
# Commands a launched line may start in turn, followed one level deeper.
CHAINED_LAUNCHERS = LAUNCHERS | EXTRA_WRAPPERS | {
    "xargs",
    "gxargs",
    "find",
    "fd",
    "fdfind",
    "env",
    "genv",
}
# Options that take the next word as a value: xargs short letters (also ending a
# cluster such as -tI or -0n) and long forms written without `=`.
XARGS_VALUE_LETTERS = set("InPLdsEaJRS")
# --replace, --max-lines and --eof take their value only with `=` (GNU optional
# arguments), so a bare one consumes nothing.
XARGS_LONG_VALUES = {
    "--max-args",
    "--max-procs",
    "--max-chars",
    "--delimiter",
    "--arg-file",
}
ENV_VALUE_OPTIONS = {"-P", "-u", "-C", "-a", "--unset", "--chdir", "--argv0"}
ASSIGNMENT_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")


def program_words(tail):
    """The wrappers and program word at the start of a launched command line: unwrap()
    strips env, nice, timeout and friends, so `env sudo rm x` gives env and sudo."""
    if not tail:
        return []
    name, rest = unwrap(tail)
    if name is None:
        return tail[:1]
    return tail[: len(tail) - len(rest)]


def launch_line(tail, depth):
    """Program words of a launched command line, following a launcher it starts in turn
    (`xargs caffeinate sudo rm`, `noglob xargs sudo rm`)."""
    if depth >= MAX_NESTING:
        # Too deep to follow: every word may be the program.
        return [w for w in tail if w is not None]
    found = program_words(tail)
    if not found:
        return found
    program = found[-1]
    if program and any(c.isspace() for c in program):
        # unwrap() took a quoted string (env -S 'sudo rm') as the program.
        for segment in command_segments(program):
            found += launch_line(segment, depth + 1)
        return found
    if program and posixpath.basename(program).casefold() in SHELLS:
        # `xargs -I{} sh -c 'sudo rm {}'`, `find … -exec bash -c '…' _ {} \;`: the -c
        # string is the command line the shell runs.
        rest = tail[len(found) :]
        for index, word in enumerate(rest[:-1]):
            if word is None or not word.startswith("-") or word.startswith("--"):
                break
            if "c" in word[1:] and rest[index + 1] is not None:
                for segment in command_segments(rest[index + 1]):
                    found += launch_line(segment, depth + 1)
                break
    base = posixpath.basename(program).casefold() if program else None
    if base in CHAINED_LAUNCHERS:
        first = posixpath.basename(tail[0]).casefold() if tail[0] else None
        found += launched_programs(first, base, tail, tail[len(found) :], depth + 1)
    return found


def option_takes_value(arg, letters, long_options):
    """Whether a launcher option consumes the next word: a long option in the set
    written without `=`, or a short cluster whose first value letter is its last
    character (`-tI {}`, `-0n 1`). `-IFILE` carries its value: the letters after the
    first value letter are the value, not more options."""
    if arg.startswith("--"):
        return arg in long_options
    for index, char in enumerate(arg[1:], start=1):
        if char in letters:
            return index == len(arg) - 1
    return False


def command_segments(text):
    """The simple commands of a quoted command line (`cd /tmp && sudo ls`,
    `df -h | sudo tee x`), split on && || ; | & with leading NAME=value words dropped."""
    segments = []
    for part in re.split(r"&&|\|\||[;|&\n]", text):
        tokens = part.split()
        while tokens and ASSIGNMENT_WORD.match(tokens[0]):
            tokens.pop(0)
        if tokens:
            segments.append(tokens)
    return segments


def xargs_command(args):
    """The words of the command xargs runs, [] when it names none. A word known only at run time in
    front of it counts as an option."""
    index = 0
    while index < len(args):
        option = args[index] or "-"
        if not option.startswith("-"):
            return args[index:]
        index += 2 if option_takes_value(option, XARGS_VALUE_LETTERS, XARGS_LONG_VALUES) else 1
    return []


def launched_programs(first, base, words, args, depth=0):
    """Words naming the program a launcher runs: xargs's command, find -exec/-ok,
    fd -x/-X/--exec(-batch), an unknown wrapper's first operand, env's command (-S
    string, --split-string, after -P DIR), and every argument of a launcher that takes a
    command line (chronic, watch, …), plus the first word of any argument that holds a
    whole command string (`watch 'sudo ls'`, `flock f -c 'sudo ls'`)."""
    found = []
    if base in {"xargs", "gxargs"} and xargs_command(args):
        found += launch_line(xargs_command(args), depth)
    if base in {"find", "fd", "fdfind"}:
        for index, a in enumerate(args[:-1]):
            if a in {"-exec", "-execdir", "-ok", "-okdir", "--exec", "--exec-batch"} or (
                base != "find" and a is not None and FD_EXEC_CLUSTER.fullmatch(a)
            ):
                found += launch_line(args[index + 1 :], depth)
    # unwrap() strips some launchers itself (`time -o f sudo ls` leaves base `f`), so the
    # raw first word counts too.
    launcher_args = (
        args if base in LAUNCHERS else words[1:] if first in LAUNCHERS else None
    )
    if launcher_args is not None:
        # Their options and operands vary; any argument may be the program, and a
        # quoted argument may be a whole command line.
        for index, a in enumerate(launcher_args):
            if a is None:
                continue
            found.append(a)
            if any(c.isspace() for c in a):
                for segment in command_segments(a):
                    found += launch_line(segment, depth)
            elif posixpath.basename(a).casefold() in CHAINED_LAUNCHERS:
                found += launch_line(launcher_args[index:], depth)

    def walk(wrapper, sequence):
        # Nested wrappers (`builtin command sudo x`); exec's -a NAME takes a value.
        skip = False
        for index, a in enumerate(sequence):
            if skip:
                skip = False
                continue
            if a is None:
                return
            if a.startswith("-"):
                # exec -a NAME, also clustered (`exec -la NAME`).
                skip = wrapper == "exec" and not a.startswith("--") and a.endswith("a")
                continue
            name = posixpath.basename(a).casefold()
            if name not in EXTRA_WRAPPERS:
                # Hand the rest on: `noglob env sudo ls`, `noglob xargs sudo rm`.
                found.extend(launch_line(sequence[index:], depth))
                return
            found.append(a)
            wrapper = name

    if base in EXTRA_WRAPPERS:
        walk(base, args)
    if first in EXTRA_WRAPPERS and words is not args:
        # unwrap() may have taken `exec -a x sudo` apart at the wrong word.
        walk(first, words[1:])
    if first in {"env", "genv"} or base in {"env", "genv"}:
        start = 1 if first in {"env", "genv"} else len(words) - len(args)
        index = start
        while index < len(words):
            w = words[index]
            if w is None:
                break
            text = None
            if w.startswith("--split-string"):
                text = w.partition("=")[2] or (
                    words[index + 1] if index + 1 < len(words) else None
                )
            elif w.startswith("-") and not w.startswith("--") and "S" in w:
                # -S STRING, -iS STRING, -S'STRING'.
                attached = w[w.index("S") + 1 :]
                text = attached or (words[index + 1] if index + 1 < len(words) else None)
            if text is not None:
                tokens = [
                    t for t in text.split() if not ASSIGNMENT_WORD.match(t) and not t.startswith("-")
                ]
                found += launch_line(tokens, depth)
                break
            if w in ENV_VALUE_OPTIONS:
                index += 2
                continue
            if w.startswith("-") or ASSIGNMENT_WORD.match(w):
                index += 1
                continue
            # env -P /usr/bin sudo ls: the first plain word is the program.
            found += launch_line(words[index:], depth)
            break
    return found


def credential_read(tool, tool_input, cwd, decisions):
    """Read, Grep and Glob of a credential file ask (formerly the settings rules
    Read(~/.aws/**) and friends, moved here so the dialog can carry a reading).

    Read: file_path inside a credential path (CREDENTIAL_PATHS minus
    CREDENTIAL_EXCEPTIONS). Grep: its search root (path, else the cwd) inside a
    credential path, or above one (`path=~/.config/gh`, `path=~`, cwd ~ with
    `glob=.npmrc`): Grep searches hidden files, so a search from an ancestor reaches the
    credentials whatever its glob says. Glob lists names only, so it asks when the fixed
    part of its pattern (joined to path or the cwd, after brace expansion, cut at a whole
    path segment) lies inside a credential path. Every path is compared lexically, as its
    realpath and without the /System/Volumes/Data firmlink, case-folded."""
    if not isinstance(tool_input, dict):
        decisions.ask(f"{tool} has no input to check")
        return
    roots = credential_roots()
    allowed = credential_exceptions()

    def under(path, prefixes):
        return any(path == r or path.startswith(r + "/") for r in prefixes)

    def inside(raw):
        lexical = tool_path(raw, cwd)
        if exception_holds(lexical):
            # The path as written is an exception (~/.ssh/id_ed25519.pub), even when it
            # is a symlink into a hidden store such as sops-nix.
            return False
        return any(
            under(p, roots) and not under(p, allowed) for p in path_aliases(lexical)
        )

    def reachable(root):
        """Whether Grep's filters can reach a credential root below its search root.
        A directory's files are unknown, so any filter may match them; a single file
        (.npmrc, .credentials.json) is skipped when a glob or type filter excludes its
        name. A credential path that does not exist holds nothing to read (macOS keeps
        the Claude Code login in the Keychain, not .credentials.json)."""
        if not os.path.lexists(root):
            return False
        if os.path.isdir(root):
            return True
        name = posixpath.basename(root)
        globs = tool_input.get("glob")
        if isinstance(globs, str) and globs:
            if re.search(r"[!\\]|\[\^", globs):
                # Negation (`!*.md`), escapes and negated classes: fnmatch cannot tell
                # what they let through, so assume the file is reached.
                return True
            patterns = [
                g
                for p in split_outside_braces(globs)
                for g in expand_braces(p)
                if g.strip()
            ]
            if not patterns or any("{" in g or "}" in g for g in patterns):
                # A brace group left unexpanded (`{json}` with one option, or past the
                # expansion limit) is still an alternation to rg.
                return True
            return any(
                fnmatch.fnmatchcase(name, posixpath.basename(g).casefold())
                or fnmatch.fnmatchcase(root, g.casefold())
                for g in patterns
            )
        kind = tool_input.get("type")
        if isinstance(kind, str) and kind:
            return kind.casefold() in CREDENTIAL_FILE_TYPES
        return True

    def above(raw):
        lexical = tool_path(raw, cwd)
        return any(
            any(r.startswith(p.rstrip("/") + "/") and reachable(r) for r in roots)
            for p in path_aliases(lexical)
        )

    if tool == "Read":
        raw = tool_input.get("file_path")
        if isinstance(raw, str) and raw and inside(raw):
            decisions.ask(f"Read reads {raw}, a credential path")
        return
    path = tool_input.get("path")
    search_root = path if isinstance(path, str) and path else (cwd or os.getcwd())
    if tool == "Grep":
        if inside(search_root):
            decisions.ask(f"Grep searches {search_root}, a credential path")
        elif above(search_root):
            decisions.ask(
                f"Grep searches {search_root}, which holds credential files "
                "(Grep reads hidden files too)"
            )
        return
    # Glob
    if inside(search_root):
        decisions.ask(f"Glob lists {search_root}, a credential path")
        return
    pattern = tool_input.get("pattern")
    if not isinstance(pattern, str) or not pattern:
        return
    for expanded in expand_braces(pattern):
        fixed = glob_fixed_prefix(expanded)
        if not fixed:
            continue
        if not (fixed.startswith(("/", "~/")) or fixed == "~"):
            fixed = posixpath.join(search_root, fixed)
        if inside(fixed):
            decisions.ask(f"Glob lists {pattern}, a credential path")
            return


def split_outside_braces(text):
    """Grep's glob list split on whitespace and commas, except commas inside a brace
    group (`*.{yml,yaml}` stays one pattern)."""
    parts, current, depth = [], [], 0
    for char in text:
        if char == "{":
            depth += 1
        elif char == "}" and depth:
            depth -= 1
        if depth == 0 and (char == "," or char.isspace()):
            if current:
                parts.append("".join(current))
            current = []
            continue
        current.append(char)
    if current:
        parts.append("".join(current))
    return parts


def exception_holds(lexical):
    """Whether a normalised absolute path is exactly a CREDENTIAL_EXCEPTIONS entry as
    written. Such a file may link anywhere (~/.ssh/id_ed25519.pub into sops-nix). A path
    below an entry (config.d/x) gets no literal pass: its realpath is checked like any
    other, so config.d -> ~ or config.d/h -> ~/.aws still reaches the credentials."""
    folded = lexical.casefold()
    return any(folded == expand_home(entry).casefold() for entry in CREDENTIAL_EXCEPTIONS)


def credential_exceptions():
    """CREDENTIAL_EXCEPTIONS case-folded, also under their real parent directory: with
    ~/.ssh -> ~/realssh, ~/realssh/config.d/work is still an ssh config file. The last
    component is not followed, so id_ed25519.pub linking into sops-nix does not make the
    sops-nix file an exception."""
    paths = set()
    for entry in CREDENTIAL_EXCEPTIONS:
        path = expand_home(entry)
        paths.add(path.casefold())
        real_parent = os.path.realpath(posixpath.dirname(path))
        paths.add(posixpath.join(real_parent, posixpath.basename(path)).casefold())
    return sorted(paths)


def credential_roots():
    """CREDENTIAL_PATHS case-folded, also as realpath: a symlinked ~/.ssh
    (-> ~/realssh) makes ~/realssh/id_x the same key."""
    roots = set()
    for entry in CREDENTIAL_PATHS:
        path = expand_home(entry)
        roots.add(path.casefold())
        roots.add(os.path.realpath(path).casefold())
    return sorted(roots)


def glob_fixed_prefix(pattern):
    """The leading path segments of a glob that hold no wildcard: `~/.aws/*` gives
    `~/.aws`, `~/.a*/credentials` gives `~`, `src/x.py` gives `src/x.py`."""
    fixed = []
    for segment in pattern.split("/"):
        if re.search(r"[*?\[{]", segment):
            break
        fixed.append(segment)
    joined = "/".join(fixed)
    if pattern.startswith("/") and not joined:
        return "/"
    return joined


# rg --type names whose globs can match a credential file (.credentials.json,
# config.json, hosts.yml); any other type skips a single credential file.
CREDENTIAL_FILE_TYPES = {"json", "yaml", "config", "all"}

# macOS firmlink: /System/Volumes/Data/Users/x is /Users/x.
FIRMLINK = "/system/volumes/data"


def path_aliases(path):
    """Case-folded spellings of one absolute path: lexical, realpath, and both without
    the /System/Volumes/Data firmlink prefix."""
    found = set()
    for candidate in {path, os.path.realpath(path)}:
        folded = candidate.casefold().rstrip("/") or "/"
        found.add(folded)
        if folded.startswith(FIRMLINK + "/"):
            found.add(folded[len(FIRMLINK) :])
        elif folded == FIRMLINK or FIRMLINK.startswith(folded + "/"):
            # /System/Volumes/Data (or /System/Volumes) holds all of /.
            found.add("/")
    return found


def tool_path(raw, cwd):
    """The path Write/Edit actually write: a leading `~` or `~/` expands with HOME (not
    `~user`, which the tools leave alone), a relative path joins the payload cwd, then a
    purely lexical normpath. Same rule as tool_path in conf.d/agent-hooks/imp_permit_gate.py;
    keep the two in step."""
    if raw == "~" or raw.startswith("~/"):
        raw = os.path.expanduser("~") + raw[1:]
    return posixpath.normpath(posixpath.join(cwd or os.getcwd(), raw))


def human_switch(path):
    """True when an absolute path is a Claude settings file or a hook off switch.

    Symlinks in the parent are followed (~/.claude may link to the config dir). Every
    component compares case-folded: APFS ignores case, so ~/.config/CLAUDE/Settings.json
    and Agent-Hooks/IMP-PERMITS are the real files."""
    if not path or not path.startswith("/"):
        return False
    path = posixpath.normpath(path)
    real = os.path.join(
        os.path.realpath(posixpath.dirname(path)), posixpath.basename(path)
    )
    config = claude_dir().casefold()
    state_files = claude_state_files()
    switches = [*map(expand_home, SWITCH_DIRS), PERMITS_ROOT]
    roots = {name.casefold() for root in switches for name in (root, os.path.realpath(root))}
    candidates = set()
    for candidate in {path, real}:
        folded = candidate.casefold()
        candidates.add(folded)
        # /System/Volumes/Data/Users/x/.claude/settings.json is the same file.
        if folded.startswith(FIRMLINK + "/"):
            candidates.add(folded[len(FIRMLINK) :])
    for folded in candidates:
        parent, name = posixpath.split(folded)
        if name in SETTINGS_NAMES and (
            parent == config or posixpath.basename(parent) == ".claude"
        ):
            return True
        # Hook scripts the settings register, and MCP servers and project trust.
        if folded in state_files or folded.startswith(f"{config}/hooks/"):
            return True
        if any(folded == root or folded.startswith(root + "/") for root in roots):
            return True
    return False


def matches(value, patterns):
    return value is not None and any(fnmatch.fnmatchcase(value, p) for p in patterns)


def summary(words, limit=6):
    shown = ["…" if w is None else w for w in words[:limit]]
    text = shlex.join(shown)
    return text if len(words) <= limit else text + " …"


def expand_home(path):
    if path == "~" or path.startswith("~/"):
        return HOME + path[1:]
    return path


def unescape_double(text):
    result, index = [], 0
    while index < len(text):
        if (
            text[index] == "\\"
            and index + 1 < len(text)
            and text[index + 1] in '$`"\\\n'
        ):
            index += 1
            if text[index] == "\n":
                index += 1
                continue
        result.append(text[index])
        index += 1
    return "".join(result)


class Source(bytes):
    """The text a tree was read from. negated: where the groups start whose `!` was blanked."""

    negated = frozenset()


def without_prefixes(root, data):
    """The text with blanks for each `time` and `!` in front of a compound command, which the
    parser then reads right, or None when there is none. Every offset stays."""
    text, negated = bytearray(data), set(data.negated)
    for node in _walk(root):
        if node.type != "command":
            continue
        # The parser takes `{ {` for one word.
        words = [(child.text.split() or [b""])[0] for child in node.children[:3]]
        size = 2 if words[1:2] == [b"-p"] else 1
        if words[0] == b"time" and set(words[size : size + 1]) & (OPENERS | {b"!"}):
            start, end = node.start_byte, node.children[size - 1].end_byte
        elif words[0] in OPENERS and node.parent.type == "negated_command":
            start, end = node.parent.start_byte, node.parent.start_byte + 1
            negated.add(node.start_byte)
        else:
            continue
        text[start:end] = b" " * (end - start)
    if text == data:
        return None
    clearer = Source(text)
    clearer.negated = frozenset(negated)
    return clearer


# Words that may span lines: a newline in them does not end the command's line.
MULTILINE = {
    "string", "raw_string", "ansi_c_string", "expansion", "arithmetic_expansion",
    "command_substitution", "process_substitution",
}


def in_word(node, at):
    """Whether the byte `at` is in a string, an expansion, a substitution or `((…))` below the
    node."""
    holder = node.descendant_for_byte_range(at, at + 1)
    while holder is not None and holder != node:
        if holder.type in MULTILINE or holder.child_count and holder.children[0].type == "((":
            return True
        holder = holder.parent
    return False


def data_row(redirect, data):
    """The line a heredoc's data starts on, by newlines, since the parser takes a first line that
    starts with a backslash for words of the command. A newline in a word does not end the
    command's line, nor does one behind a backslash that is in no token."""
    start = next(c for c in redirect.children if c.type == "heredoc_start")
    row, end = start.start_point[0] + 1, data.index(b"\n", start.end_byte)
    while in_word(redirect, end) or (
        data[end - 1 : end] == b"\\"
        and redirect.descendant_for_byte_range(end - 1, end).child_count
    ):
        row, end = row + 1, data.index(b"\n", end + 1)
    return row


class Shell:
    """Static view of a Bash command: words per simple command, in source order."""

    def __init__(self, parser, decisions, targets, cwd, sandboxed=False):
        self.parser = parser
        self.decisions = decisions
        self.targets = targets
        # Claude Code runs this call inside its sandbox (see sandboxed_claude).
        self.sandboxed = sandboxed
        # Counts the remote scripts being walked (Remote.script): their paths are the host's.
        self.remote = 0
        self.nesting = 0
        # Directories an earlier command in this call creates (mkdir, git clone/init,
        # git worktree add), so their absence now is expected rather than a failed cd.
        self.created = set()
        # Where the shell may be: (directory, whether GIT_DIR or GIT_WORK_TREE was set earlier in
        # the call). None is a directory the text does not tell; nothing at all, code behind an
        # exit. A discard is snapshotted in all of them.
        self.at = frozenset({(cwd, False)})
        # Where it is if the command just read failed, None for the same places.
        self.failed = None
        # Where each loop and function around the code being read was left (break, return), and where
        # a function did what leaves the loop that calls it.
        self.leaves, self.returns, self.broken = [], [], frozenset()
        # Bodies of the functions defined so far, read where they are called: of each name the
        # newest first, then those it replaced, any of which may be the one that runs (`[ -n "$DRY" ]
        # && run() { echo "$@"; }`). redefined holds each change of them, for the keys of known;
        # defining, the definitions being read.
        self.functions, self.redefined, self.defining = {}, set(), []
        # Where the shell was after a loop or function body, per place it was read from. The node
        # is kept with it, so that no other tree gets its id.
        self.known = {}
        # The words each variable of the text may hold, for a command that one names; the arguments
        # the function being read may have, with None among them when they are not known; those
        # each function being called was called with, the outermost call first; and whether what is
        # being read is only what a name known at run time may call.
        self.values, self.arguments, self.calling, self.guess = {}, (None,), {}, False
        # The body of the function being read, and the SQL that functions take from their arguments:
        # (body, reason, record) of the question it is, unless the calls settle it.
        self.body, self.uncalled = None, []
        # Code of `trap` with what it knows, and the places the shell was in since.
        self.traps, self.visited = [], frozenset()
        # Whether what the command prints becomes words or input of a command that may open it
        # (`ls ~/.ssh/id_* | xargs cat`, `cat $(ls …)`).
        self.fed = False
        # The left side of the list being read, once it was read itself, and where the shell was
        # then.
        self.walked, self.halfway = None, frozenset()

    @contextlib.contextmanager
    def child(self):
        """A child shell: where it goes and what it defines ends with it."""
        saved = self.at, self.failed, self.functions, self.leaves, self.returns, self.broken
        arguments = self.arguments
        self.functions, self.leaves, self.returns = dict(self.functions), [], []
        try:
            yield
        finally:
            if self.traps:
                self.visited |= self.at
            self.at, self.failed, self.functions, self.leaves, self.returns, self.broken = saved
            self.arguments = arguments

    def lost(self):
        """The places after a cd to somewhere the text does not tell."""
        return frozenset((None, elsewhere) for _, elsewhere in self.at)

    def elsewhere(self):
        """The places after GIT_DIR or GIT_WORK_TREE was set."""
        return frozenset((place, True) for place, _ in self.at)

    @staticmethod
    def under(path, directories):
        return any(path == d or path.startswith(d + "/") for d in directories)

    def is_created(self, path):
        return self.under(path, self.created)

    @staticmethod
    def seen_from(place, path):
        """The absolute path a word names from a directory, None when the text does not tell."""
        path = expand_home(path)
        if not path.startswith("/"):
            if place is None:
                return None
            path = posixpath.join(place, path)
        return posixpath.normpath(path)

    def absolutes(self, path):
        """Every absolute path a word may name here."""
        return {self.seen_from(place, path) for place, _ in self.at or {(None, False)}}

    # -- parsing -----------------------------------------------------------------

    def parse(self, source):
        """(root node, text it was read from), None when the parser cannot read it."""
        data, read = Source(self.readable(source).encode("utf-8")), None
        while data is not None:
            tree = self.parser.parse(data)
            if tree is None or tree.root_node.has_error:
                if read is not None:
                    # Read as plain words, an `exit` in it would seem to run for sure.
                    self.decisions.ask("what `time` or `!` runs here cannot be read")
                break
            read = tree.root_node, data
            data = without_prefixes(*read)
        if read is not None:
            self.remember(*read)
        return read

    def readable(self, source):
        """The text for the parser: see lib/shell_text.py. Bashka passes such a call too."""

        def parse(data):
            return getattr(self.parser.parse(data), "root_node", None)

        return readable(source.encode("utf-8"), parse).decode("utf-8")

    def remember(self, root, data):
        """Note every value the text gives a variable: `TF=terraform`, `T="mise x tf -- terraform"`,
        `cmd=(terraform apply)`, `cmd+=(-auto-approve)`, and none at all with `RUN=`."""
        for node in _walk(root):
            if node.type != "variable_assignment":
                continue
            name, value = node.child_by_field_name("name"), node.child_by_field_name("value")
            if name is None:
                continue
            if value is None:
                words = ()
            elif value.type == "array":
                words = tuple(
                    (self.literal(c, data), (str if one_word(c) else Loose)(self.text(c, data)))
                    for c in value.named_children
                    if c.type != "comment"
                )
            else:
                spelled = self.literal(value, data)
                if spelled is None and value.type == "string":
                    spelled = self.text(value, data)[1:-1]
                if spelled is None or "$(" in spelled or "`" in spelled:
                    continue
                words = tuple((None if "$" in word else word, word) for word in spelled.split())
            known = self.values.setdefault(self.text(name, data), [])
            added = [words]
            if known and any(child.type == "+=" for child in node.children):
                # Any of them may be the one it is added to (`if …; then cmd+=(a); else cmd+=(b); fi`).
                added = [value + words for value in known]
            known[:] = list(dict.fromkeys([*known, *added]))[-MAX_KNOWN:]

    def may_run(self, words):
        """The commands that one with run-time words may be, as far as the text tells: with the
        arguments of the function it stands in, or with a value of the variable that names it or is
        the first argument of a function (`run "${cmd[@]}"`)."""
        texts = getattr(words, "texts", [])
        if None not in words or len(texts) != len(words):
            return
        if any(text and ARGUMENT_WORD.fullmatch(text) for text in texts):
            filled = [words.with_arguments(a) for a in self.arguments if a is not None]
            filled = [f for index, f in enumerate(filled) if f is not words and f not in filled[:index]]
            if filled:
                yield from filled
                return
        index = words.index(None)
        found = texts[index] and VARIABLE_WORD.fullmatch(texts[index])
        name, before = unwrap(words[:index])
        if not found or name is not None and (before or name not in self.functions):
            return
        quote, name, braced, array = found.groups()
        for value in self.values.get(name or braced, ()):
            if array or not quote or len(value) == 1:
                yield words.filled(index, value)

    def shifted(self, words, args):
        """The arguments after `shift` or `set --`: both ways when it may not run, and every rest of
        them when the count is not known."""
        found, certain = [], self.certain(words.node)
        for known in self.arguments:
            if words[len(words) - len(args) - 1] == "set":
                filled = words if known is None else words.with_arguments(known)
                after = [filled.held(len(words) - len(args) + 1)]
            elif known is None:
                after = [None]
            elif args and not (args[0] or "").isdigit():
                after = [known[count:] for count in range(len(known) + 1)]
            else:
                count = int(args[0]) if args else 1
                after = [known[count:] if count <= len(known) else known]
            found += after if certain else [known, *after]
        return tuple(dict.fromkeys(found))[:MAX_KNOWN]

    def text(self, node, data):
        return data[node.start_byte : node.end_byte].decode("utf-8")

    def literal(self, node, data):
        kind = node.type
        text = self.text(node, data)
        if kind == "word":
            try:
                parts = shlex.split(text.replace("\\\n", ""), comments=False)
            except ValueError:
                return None
            return expand_home(parts[0]) if len(parts) == 1 else None
        if kind == "number":
            return text
        if kind == "raw_string":
            return text[1:-1]
        if kind == "string_content":
            return unescape_double(text)
        if kind == "string":
            # The bytes between the children (a newline inside "…") belong to the text;
            # the parser drops them from string_content.
            values, position = [], node.start_byte + 1
            for child in node.children:
                if not child.is_named:
                    continue
                gap = data[position : child.start_byte].decode("utf-8")
                values += [unescape_double(gap) if gap else "", self.literal(child, data)]
                position = child.end_byte
            gap = data[position : node.end_byte - 1].decode("utf-8")
            values.append(unescape_double(gap) if gap else "")
            return None if any(v is None for v in values) else "".join(values)
        if kind in {"concatenation", "command_name"}:
            values = [self.literal(c, data) for c in node.children if c.is_named]
            return None if any(v is None for v in values) else "".join(values)
        if kind in {"simple_expansion", "expansion"} and text in {"$HOME", "${HOME}"}:
            return HOME
        if kind == "simple_expansion" and text[1:2].isspace():
            # A lone `$` at the end of a line or word: the parser reads on for a name.
            return text
        return None

    def static_words(self, root, data):
        """Every static word anywhere in the tree, to resolve loop-variable hosts."""
        found, stack = set(), [root]
        while stack:
            node = stack.pop()
            if node.type in {"word", "raw_string", "string"}:
                value = self.literal(node, data)
                if value is not None:
                    found.add(value)
            stack.extend(node.children)
        return found

    def commands(self, node, data, redirects=(), outer=None, handled=False):
        """Yield (words, assignments, redirect nodes) for each simple command, with self.at set to
        where the shell may be then; the reader moves it on for a cd. At the end self.at is where
        the shell is if the node succeeded, and the value returned is where it is if it failed.

        Every redirect is checked, wherever the parser hangs it: those of a command and of a
        redirected_statement as before, any other `file_redirect` (on `$(< f)`, on a function
        definition, ...) here. handled marks a redirect already checked by its parent."""
        kind = node.type
        if kind == "file_redirect" and not handled:
            self.redirect_writes("a redirect", (node,), data)
            self.redirect_reads("a redirect", (node,), data)
        left, walked = self.left(node), self.walked
        if left is not None and left != walked:
            # The left side of a list first, then the node again for the rest of it.
            failed = yield from self.commands(left, data)
            halfway = self.at | failed
            self.walked = left
            operator = left.next_sibling.type
            failed = yield from self.right(operator, node, failed, data, redirects, outer)
            self.walked, self.halfway = walked, halfway
            return failed
        if kind == "redirected_statement":
            return (yield from self.redirected(node, data, redirects))
        if kind == "command":
            if len(self.at) > MAX_PLACES:
                # Every `mkdir a && cd a && make && cd ..` doubles them, and each round of a loop
                # may make a directory in the last one.
                self.at = self.lost()
            words, assignments, inner = Words(), [], []
            words.node = node
            words._data, words._start = data, node.start_byte
            words._end = (outer or node).end_byte
            words._gaps = heredoc_bodies(outer or node)
            for index, child in enumerate(node.children):
                field = node.field_name_for_child(index)
                if child.type == "variable_assignment":
                    assignments.append(self.assignment(child, data))
                elif field in {"name", "argument"}:
                    value = self.literal(child, data)
                    words.append(value)
                    spelled = self.text(child, data) if value is None else None
                    if value is None and not one_word(child):
                        spelled = Loose(spelled)
                    words.tails.append(static_tail(spelled) if value is None else None)
                    words.texts.append(spelled)
                elif child.type.endswith("redirect"):
                    inner.append(child)
            for redirect in redirects:
                for late in self.late_words(redirect, data):
                    words.append(self.literal(late, data))
                    words.tails.append(None)
                    words.texts.append(None)
            before, self.failed = self.at, None
            yield words, assignments, tuple(redirects) + tuple(inner)
            if self.traps:
                self.visited |= before | self.at
            after, failed = self.at, self.at if self.failed is None else self.failed
            if self.opens((*redirects, *inner), data):
                failed |= before
            # Substitutions run first.
            self.at = before
            for child in node.children:
                yield from self.nested_substitutions(child, data)
            self.at = after
            return failed
        if kind in {"declaration_command", "variable_assignment"}:
            names = {
                self.text(c.child_by_field_name("name"), data)
                for c in (
                    [node] if kind == "variable_assignment" else node.named_children
                )
                if c.type == "variable_assignment" and c.child_by_field_name("name")
            }
            if names & {"GIT_DIR", "GIT_WORK_TREE"}:
                self.at = self.elsewhere()
        if kind == "pipeline":
            # Each stage runs in a child shell of its own; zsh runs the last one in this shell.
            start = failed = self.at
            stages, fed = [c for c in node.children if c.is_named], self.fed
            for child in node.children:
                self.at = start
                last = (redirects, outer) if child == node.children[-1] else ()
                later = stages[stages.index(child) + 1 :] if child in stages else []
                self.fed = fed or not all(self.filter_stage(s, data) for s in later)
                failed = yield from self.commands(child, data, *last)
            self.fed = fed
            self.at |= start | failed
            return self.at
        if kind == "negated_command":
            failed = yield from self.commands(node.children[-1], data, redirects, outer)
            self.at, failed = failed, self.at
            return failed
        if kind == "list":
            return (yield from self.commands(node.children[-1], data, redirects, outer))
        if kind in {"subshell", "command_substitution", "process_substitution"}:
            fed, self.fed = self.fed, self.fed or kind != "subshell"
            with self.child():
                yield from self.sequence(node.children, data)
            self.fed = fed
            return self.at
        if kind in {"program", "compound_statement", "do_group"}:
            failed = yield from self.sequence(node.children, data)
        elif kind == "if_statement":
            failed = yield from self.branches(node, data)
        elif kind in LOOPS:
            failed = yield from self.loop(node, data)
        elif kind == "case_statement":
            start, ends, failed = self.at, self.at, frozenset()
            for child in node.children:
                if child.type != "case_item":
                    yield from self.commands(child, data)
                    continue
                self.at = start
                failed |= yield from self.sequence(child.children, data)
                ends |= self.at
            self.at = ends
        else:
            if kind == "function_definition":
                # Read here for what it may ask about, and again where it is called.
                name, body = node.child_by_field_name("name"), node.child_by_field_name("body")
                self.defining.append(body)
                around, self.body = self.body, body
                with self.child():
                    self.arguments = (None,)
                    for child in node.children:
                        yield from self.commands(child, data)
                self.defining.pop()
                self.body = around
                name = self.text(name, data)
                before = self.functions.get(name, ())
                newest = before[0][0].text if before else None
                if newest != body.text:
                    self.redefined.add((name, newest, body.text))
                    others = (known for known in before if known[0].text != body.text)
                    self.functions[name] = ((body, data), *others)
            else:
                for child in node.children:
                    yield from self.commands(child, data)
            failed = self.at
        if node.start_byte in data.negated and kind in GROUPS:
            self.at, failed = failed, self.at
        return failed

    def certain(self, node):
        """Whether a command is a statement of its own of the function or script it is in, so that it
        runs for sure."""
        above, after = node.parent, node.next_sibling
        if above is None or after is not None and after.type == "&":
            return False
        return (
            above.type == "program"
            and not self.nesting
            or above.parent is not None
            and above.parent.type == "function_definition"
        )

    def sequence(self, nodes, data):
        """Statements one after the other, each from where the one before may have ended."""
        failed, before, listed = frozenset(), self.at, False
        for node in nodes:
            if node.type == "&":
                # In the background, so in a child shell; of `a && b &` zsh runs only b there.
                self.at, failed = before | (self.halfway if listed else before), frozenset()
            elif node.is_named:
                self.at |= failed
                before, listed = self.at, self.left(node) is not None
                failed = yield from self.commands(node, data)
        return failed

    def right(self, operator, node, failed, data, redirects=(), outer=None):
        """The right side of `&&` or `||`, from where its left side succeeded or failed."""
        if operator == "&&":
            return failed | (yield from self.commands(node, data, redirects, outer))
        passed, self.at = self.at, failed
        failed = yield from self.commands(node, data, redirects, outer)
        self.at |= passed
        return failed

    def branches(self, node, data):
        """An if statement: each clause starts where the conditions before it failed."""
        clauses = [c for c in node.children if c.type in {"elif_clause", "else_clause"}]
        ends = failed = frozenset()
        for clause in (node, *clauses):
            parts = [c for c in clause.children if c not in clauses]
            split = next((i for i, c in enumerate(parts) if c.type == "then"), 0)
            refused = yield from self.sequence(parts[:split], data)
            failed |= yield from self.sequence(parts[split:], data)
            ends |= self.at
            self.at = refused
        self.at |= ends
        return failed

    def loop(self, node, data):
        """A loop, read once from the same places. Where a `break 2` or `return` in it leaves
        counts for what is around it each time."""
        key = node.id, self.at, bool(self.defining), bool(self.traps), len(self.created)
        key += self.arguments, self.fed, len(self.redefined), self.guess
        if key not in self.known:
            leaves, returns = self.leaves, self.returns
            self.leaves, self.returns = [frozenset()], [frozenset() for _ in returns[-1:]]
            yield from self.rounds(node, data)
            self.known[key] = self.at, (*self.leaves, *self.returns), self.arguments, node
            self.leaves, self.returns = leaves, returns
        self.at, (broken, *returned), self.arguments, _ = self.known[key]
        self.leaves = [places | broken for places in self.leaves]
        self.broken |= broken
        if returned:
            self.returns[-1] |= returned[0]
        return self.at

    def rounds(self, node, data):
        """Rounds of a loop until one starts nowhere new, and with no other arguments (`shift`) or
        functions. It may end before each of them."""
        body = node.child_by_field_name("body")
        head = [c for c in node.children if c != body]
        condition = head[0].type in {"while", "until"}
        if not condition:
            yield from self.sequence(head, data)
        self.leaves.append(frozenset())
        start, ends, seen, settled = self.at, self.at, self.arguments, False
        while not settled:
            if not ends <= start:
                # From a new place all of them count again, else those the last round added.
                self.arguments = seen
            start |= ends
            self.at = over = start
            functions = dict(self.functions)
            if condition:
                over = yield from self.sequence(head, data)
                if head[0].type == "until":
                    self.at, over = over, self.at
            failed = yield from self.commands(body, data)
            ends = self.at | failed | self.leaves[-1]
            self.arguments = added = tuple(a for a in self.arguments if a not in seen)
            settled = ends <= start and (not added or len(seen) >= MAX_KNOWN)
            seen += added
            if functions != self.functions:
                self.arguments, settled = seen, False
        self.arguments = seen
        self.at = over | self.leaves.pop()

    @staticmethod
    def left(node):
        """The left side of a list, None for anything else. The redirect of `cd x && a 2>&1 | b` and
        the heredoc of `cd x && a <<E | b` hang on the whole list, which the parser then takes for
        the first stage of the pipeline: that is a list too, of `cd x` and the pipeline."""
        while node is not None and node.type in {"pipeline", "redirected_statement"}:
            node = (
                node.children[0]
                if node.type == "pipeline"
                else node.child_by_field_name("body")
            )
        return node.children[0] if node is not None and node.type == "list" else None

    def redirected(self, node, data, redirects=()):
        body = node.child_by_field_name("body")
        extra = tuple(c for c in node.named_children if c != body)
        before = failed = self.at
        if body is not None:
            # `a <<E | b`: the pipeline hangs under the here-document.
            piped = body.type == "command" and any(
                c.type == "pipeline" for redirect in extra for c in redirect.children
            )
            kept = self.keeps_output(extra, data)
            fed, self.fed = self.fed, self.fed or piped or kept
            failed = yield from self.commands(body, data, redirects + extra, node)
            # `exec > f`: from here on the output goes there.
            self.fed = fed or kept and body.text == b"exec"
        # tree-sitter-bash hangs the redirect of `cd x && echo > f` or `a | b > f` on the whole
        # statement; Bash applies it to the last command.
        last = body
        while last is not None and last.type in {"list", "pipeline", "negated_command"}:
            last = last.children[-1]
        if last is None or last.type != "command":
            # A bare `> f` truncates f with no command at all; a group's is opened before it runs.
            after, self.at = self.at, before
            self.redirect_writes("a redirect", extra, data)
            self.redirect_reads("a redirect", extra, data)
            self.at = after
            if self.opens(extra, data):
                failed |= before
        for redirect in extra:
            if redirect.type != "heredoc_redirect":
                yield from self.commands(redirect, data, handled=True)
                continue
            # What follows a heredoc on its line (`a <<E && b`, `a <<E | b`) hangs under it.
            operator = None
            for child in redirect.children:
                if child.type in {"&&", "||"}:
                    operator = child.type
                elif operator:
                    failed = yield from self.right(operator, child, failed, data)
                    operator = None
                elif child.type == "pipeline":
                    # The command before it is a stage too, so it moved nothing.
                    self.at = before
                    failed = yield from self.commands(child, data)
                else:
                    yield from self.commands(child, data, handled=True)
        return failed

    @staticmethod
    def late_words(redirect, data):
        """The command's words behind a redirect, which the parser gives to the redirect:
        `git 2>/dev/null reset --hard`, `git commit -F - <<EOF --no-verify`."""
        if redirect.type == "file_redirect":
            return redirect.children_by_field_name("destination")[1:]
        words = redirect.children_by_field_name("argument")
        row = data_row(redirect, data) if words else 0
        return [c for c in words if c.start_point[0] < row and c.text[:1] != b"\n"]

    def nested_substitutions(self, node, data):
        # `time (…)` is a command with a subshell in it.
        if node.type in {"command_substitution", "process_substitution", "subshell"}:
            yield from self.commands(node, data)
            return
        for child in node.children:
            yield from self.nested_substitutions(child, data)

    def assignment(self, node, data):
        name = node.child_by_field_name("name")
        value = node.child_by_field_name("value")
        return (
            self.text(name, data) if name is not None else None,
            self.literal(value, data) if value is not None else "",
        )

    def heredoc_body(self, redirects, data):
        """A heredoc's text as its reader gets it: unless the delimiter is quoted, the shell
        drops the backslash before `$`, a backtick, a backslash and a newline."""
        for redirect in redirects:
            if redirect.type == "heredoc_redirect":
                nodes = {c.type: c for c in redirect.named_children}
                parts = {kind: self.text(c, data) for kind, c in nodes.items()}
                body = parts.get("heredoc_body", "")
                if {"heredoc_start", "heredoc_end"} <= set(nodes):
                    rows = slice(data_row(redirect, data), nodes["heredoc_end"].start_point[0])
                    body = b"\n".join([*data.split(b"\n")[rows], b""]).decode("utf-8")
                if not re.search(r"[\"'\\]", parts.get("heredoc_start", "")):
                    body = re.sub(r"\\(?:([$`\\])|\n)", lambda m: m[1] or "", body)
                return body
        return None

    def has_stdin(self, redirects, data):
        for redirect in redirects:
            if redirect.type in {"heredoc_redirect", "herestring_redirect"}:
                return True
            if redirect.type == "file_redirect":
                operator = next(
                    (c.type for c in redirect.children if not c.is_named), ""
                )
                if operator == "<":
                    return True
        return False

    # -- local classification ------------------------------------------------------

    def analyse(self, source):
        parsed = self.parse(source)
        if parsed is None:
            return
        root, data = parsed
        words_seen = self.static_words(root, data)
        self.imp_permit(root, data, words_seen)
        self.run(root, data, words_seen)
        # A trap runs at the end, or wherever the shell is when the signal comes.
        places = self.at | self.visited
        for code, seen, functions in self.traps:
            self.at, self.functions = places, functions
            self.nested(code, seen)
        # What a definition said does not count once its function was read where it is called.
        called = {node for node, _, defining, *_ in self.known if not defining}
        exported = HANDS_OUT_FUNCTIONS.search(source)
        for body, *question in self.uncalled:
            if exported or body.id not in called:
                self.decisions.ask_cloud(*question)
        self.decisions.discards = [
            (repos, operation, moves, not any(body.id in called for body in definition))
            for repos, operation, moves, definition in self.decisions.discards
        ]

    def run(self, node, data, words_seen):
        """Check every simple command of the node; returns what commands() returns."""
        walk = self.commands(node, data)
        while True:
            try:
                words, assignments, redirects = next(walk)
            except StopIteration as end:
                return end.value
            self.local(words, assignments, redirects, data, words_seen)

    def imp_permit(self, root, data, words_seen):
        """A mention of imp-permit or its permits directory asks, except a read.

        A permit lets the imp-permit-gate pass one Contract-weakening edit; only the user
        issues it (conf.d/agent-hooks/imp_permit_gate.py). Running it through python3, a
        variable, xargs or a copy, or writing a permit file with python3 -c, all name it
        somewhere in the command, so the whole text is checked instead of the command
        name.

        A literal name or a glob that may expand to it is position-aware: it asks
        everywhere except as an argument of a read or list tool (READ_TOOLS) whose output
        nothing runs or keeps, see glob_readonly_arguments. Reading a permit or the
        imp_permit.py source grants nothing: a permit holds no secret, only issuing or
        writing one does, and those positions keep asking."""
        texts, globs, stack = set(), set(), [root]
        readonly_texts = set()
        readonly = self.glob_readonly_arguments(root, data)
        while stack:
            node = stack.pop()
            if node.type == "comment":
                continue
            if (node.start_byte, node.end_byte) in readonly:
                # Both spellings: words_seen holds the quote-removed literal.
                readonly_texts |= self.leaf_texts(node, data)
                readonly_texts.add(self.literal(node, data) or "")
                continue
            if node.child_count == 0 or node.type == "heredoc_body":
                globs.add(self.text(node, data))
                # imp\_permit.py runs imp_permit.py: the quote-removed spelling too.
                texts.add(self.literal(node, data) or "")
            elif node.type in {"concatenation", "string"}:
                # "imp-"'permit' joins into one word only after quote removal.
                globs.add(self.literal(node, data) or "")
            stack.extend(node.children)
        # Every word outside a read-only argument was collected above in both spellings,
        # so dropping words_seen entries that a read-only argument also spells cannot hide
        # an executed copy.
        texts |= (set(words_seen) - readonly_texts) | globs
        if any(imp_permit_literal(t) for t in texts if t) or any(
            imp_permit_globbed(t) for t in globs if t
        ):
            self.decisions.ask(
                "the command names imp-permit or its permits directory; a permit lets "
                "one Contract-weakening edit through and only the user grants it"
            )

    def leaf_texts(self, node, data):
        found, stack = set(), [node]
        while stack:
            current = stack.pop()
            if current.child_count == 0 or current.type == "heredoc_body":
                found.add(self.text(current, data))
            elif current.type in {"concatenation", "string"}:
                found.add(self.literal(current, data) or "")
            stack.extend(current.children)
        return found

    def glob_readonly_arguments(self, root, data):
        """(start, end) byte spans of the argument nodes where an imp-permit glob passes.

        Only arguments of a simple command whose executable is in READ_TOOLS, that uses
        none of its run-a-program options (find -exec, fd -x, rg --pre) and whose output
        nothing runs or keeps: not inside $(…) or <(…), no write redirect other than
        /dev/null on it or on an enclosing compound, and every later pipeline stage a
        plain READ_TOOLS or FILTER_TOOLS command. Anything else (command word, operand
        of python3/bash/source/xargs, cp/mv/tee/redirect target, for-loop list, -c code,
        heredoc) keeps the strict glob check.

        A command that can change what a read tool name runs or where its output goes
        has no read-only positions at all: a function definition (`cat() { python3 "$@";
        }`), any variable assignment (`PATH=.`, `export PATH=…`, `| PATH=. sort`), a
        builtin that rebinds names or output (exec, alias, hash, enable, …), an
        assigning expansion (`${f:=x}`) or `$_`. `command <read tool> …` and `command
        -v|-V NAME` rebind nothing (the builtin skips functions and aliases); any other
        `command`, bare `command` included, does."""
        spans = set()
        if self.rebinds(root, data):
            return spans

        def visit(node, tainted):
            kind = node.type
            if kind in {"command_substitution", "process_substitution"}:
                tainted = True
            if kind == "redirected_statement":
                body = node.child_by_field_name("body")
                extra = [c for c in node.named_children if c != body]
                # `cat x <<'EOF' | python3 -`: tree-sitter hangs the pipeline under the
                # heredoc redirect, so any heredoc counts as a kept output.
                kept = self.keeps_output(extra, data) or any(
                    c.type == "heredoc_redirect" for c in extra
                )
                for child in node.children:
                    visit(child, tainted or (child == body and kept))
                return
            if kind == "pipeline":
                stages = [c for c in node.children if c.is_named]
                for index, stage in enumerate(stages):
                    later = all(self.filter_stage(s, data) for s in stages[index + 1 :])
                    visit(stage, tainted or not later)
                return
            if kind == "command" and not tainted:
                arguments = self.readonly_command(node, data)
                for argument in arguments:
                    spans.add((argument.start_byte, argument.end_byte))
            for child in node.children:
                visit(child, tainted)

        visit(root, False)
        return spans

    def rebinds(self, root, data):
        """Whether the command can rebind a tool name or the shell's output: see
        glob_readonly_arguments."""
        if MID_WORD_CONTINUATION.search(data):
            # tree-sitter splits `imp_per\<newline>mit.py` into two words where the shell
            # sees one, so positions no longer match the words the shell runs. A
            # continuation at the end of a line (`find . \`) splits nothing.
            return True
        stack = [root]
        while stack:
            node = stack.pop()
            kind = node.type
            if kind == "function_definition":
                return True
            if kind == "variable_assignment":
                name = node.child_by_field_name("name")
                if name is None or REBINDING_VARIABLES.fullmatch(
                    self.text(name, data).split("[", 1)[0]
                ):
                    return True
            if kind == "command":
                # The raw command word: unwrap() strips exec as a wrapper, but a bare
                # `exec > f` redirects everything after it.
                name = node.child_by_field_name("name")
                word = self.literal(name, data) if name is not None else None
                if word is None or (
                    posixpath.basename(word) in REBINDING_BUILTINS
                    and self.command_reads(node, data) is None
                ):
                    return True
                if word in {"set", "shopt"}:
                    _, args, _, _ = self.command_parts(node, data)
                    if not safe_set(word, args):
                        return True
            if kind == "expansion" and (
                ASSIGNING_EXPANSION.search(self.text(node, data))
                or LAST_ARGUMENT_EXPANSION.search(self.text(node, data))
            ):
                return True
            if kind == "simple_expansion" and self.text(node, data) == "$_":
                return True
            stack.extend(node.children)
        return False

    def keeps_output(self, redirects, data):
        """A write redirect to anything but /dev/null (a copy that may be run later), or a
        duplication onto any fd but 1 and 2 (`exec 3>p; cat … >&3` copies into p)."""
        if any(t != "/dev/null" for t in self.redirect_targets(redirects, data)):
            return True
        stack = list(redirects)
        while stack:
            redirect = stack.pop()
            stack.extend(
                c for c in redirect.named_children if c.type.endswith("redirect")
            )
            if redirect.type != "file_redirect":
                continue
            operator = next((c.type for c in redirect.children if not c.is_named), "")
            destination = redirect.child_by_field_name("destination")
            if operator == ">&" and (
                destination is None
                or self.literal(destination, data) not in {"1", "2", "-"}
            ):
                return True
        return False

    def command_parts(self, node, data):
        """(base, args, argument nodes, inner redirects) of a command node, or Nones."""
        words, nodes, inner = [], [], []
        for index, child in enumerate(node.children):
            field = node.field_name_for_child(index)
            if field in {"name", "argument"}:
                words.append(self.literal(child, data))
                nodes.append(child)
            elif child.type.endswith("redirect"):
                inner.append(child)
        name, args = unwrap(words)
        if name is None:
            return None, [], [], inner
        if words[0] == "command" and len(words) - len(args) == 2 and name in READ_TOOLS:
            # `command grep -r x`: the builtin skips functions and aliases, so it runs
            # the tool itself, as the bare word would.
            return name, args, nodes[2:], inner
        if "/" in name or len(words) - len(args) > 1:
            # `./cat` or `/tmp/x/ls` may be a script the agent wrote, and a wrapper such
            # as `env PATH=. cat` may pick one: no base, so no tool set matches it.
            return None, args, nodes[len(words) - len(args) :], inner
        return posixpath.basename(name), args, nodes[len(words) - len(args) :], inner

    def command_reads(self, node, data):
        """Whether a `command` word only looks a name up (`command -v NAME`) or runs a
        READ_TOOLS tool directly (`command grep …`): the cases that rebind nothing.
        Returns the words after `command`'s own, or None."""
        words, nodes = [], []
        for index, child in enumerate(node.children):
            if node.field_name_for_child(index) in {"name", "argument"}:
                words.append(self.literal(child, data))
                nodes.append(child)
        if len(words) < 2 or words[0] != "command" or words[1] is None:
            return None
        if words[1] in READ_TOOLS:
            return nodes[2:]
        if SHORT_LOOKUP.fullmatch(words[1]):
            return nodes[2:]
        return None

    def readonly_command(self, node, data):
        """The argument nodes of a READ_TOOLS command that runs nothing, else []."""
        base, args, nodes, inner = self.command_parts(node, data)
        lookup = self.command_reads(node, data)
        if base is None and lookup is not None and not self.keeps_output(inner, data):
            # `command -v NAME` looks the names up and runs nothing.
            if not any(c.type == "variable_assignment" for c in node.children):
                return [n for n in lookup if not has_substitution(n)]
            return []
        if base not in READ_TOOLS or self.keeps_output(inner, data):
            return []
        if any(c.type == "variable_assignment" for c in node.children):
            # PATH=. cat or RIPGREP_CONFIG_PATH=./c rg may run something else.
            return []
        if any(
            a is not None
            and len(expanded := expand_braces(a)) > 1
            and any(w.startswith("-") for w in expanded)
            for a in args
        ):
            # `rg {--pre,python3} x f` or `find … {-exec,python3} {} \;`: an option
            # hidden in a brace group is not seen by the checks below. Extra operands
            # (`cat hooks/{a,b}.py`) only read more files.
            return []
        if base in EXEC_OPTION_TOOLS and (
            # A word known only at run time could be -exec, -x or --pre.
            any(a is None for a in args) or runs_program(base, args)
        ):
            return []
        # `ls $(imp-p????t …)` runs the substitution: only substitution-free arguments
        # are read-only.
        return [n for n in nodes if not has_substitution(n)]

    def filter_stage(self, node, data):
        if node.type == "redirected_statement":
            node = node.child_by_field_name("body")
        if node is None or node.type != "command":
            return False
        if any(c.type == "variable_assignment" for c in node.children):
            # `| PATH=. sort` may run another sort.
            return False
        base, args, _, _ = self.command_parts(node, data)
        if any(a is not None and len(expand_braces(a)) > 1 for a in args):
            # `| sort {-o,copy.py}`: an option hidden in a brace group.
            return False
        if base in self.functions or any(
            (a or "").startswith("--file") or base == "file" and re.match(r"-\w*f", a or "")
            for a in args
        ):
            # `sort --files0-from=-` opens the files that its input names.
            return False
        if base in FILTER_TOOLS:
            return not filter_writes(base, args)
        return base in READ_TOOLS and not (
            base in EXEC_OPTION_TOOLS
            and (any(a is None for a in args) or runs_program(base, args))
        )

    def nested(self, code, words_seen):
        """Check shell code given as text; returns where the shell is if it failed."""
        if code is None:
            return self.at
        if self.nesting >= MAX_NESTING:
            self.decisions.ask("shell code nested too deeply to check")
            return self.at
        self.nesting += 1
        try:
            parsed = self.parse(code)
            if parsed is None:
                # An unparseable script (`echo 5$; sudo id`) cannot be checked.
                self.decisions.ask("shell code that cannot be parsed cannot be checked")
                return self.at
            root, data = parsed
            return self.run(root, data, words_seen | self.static_words(root, data))
        finally:
            self.nesting -= 1

    def own_shell(self, code, words_seen, elsewhere=False):
        """Check code that a new shell runs: it knows no function of this one."""
        with self.child():
            self.functions, self.arguments = {}, (None,)
            if elsewhere:
                self.at = self.elsewhere()
            self.nested(code, words_seen)

    def launched(self, words, redirects, data, words_seen, assignments=()):
        """Check a command that another program starts: it finds no function and moves nothing
        here."""
        with self.child():
            self.functions = {}
            self.local(words, assignments, redirects, data, words_seen)

    @staticmethod
    def privilege(words, name, args):
        """The reason to ask when a command runs something as root, else None.

        sudo in a position that runs a program, compared case-insensitively (APFS finds
        /usr/bin/SUDO) and after zsh `=sudo`: a leading wrapper or the command itself
        (`sudo x`, `env A=1 sudo x`, `sudo echo hi`, `command sudo x`), or the program
        that xargs (value options skipped), find -exec, fd -x, noglob/builtin/exec -a or
        env (-S, --split-string, -P DIR) runs, with wrappers after it unwrapped
        (`xargs env sudo rm`); any argument of a launcher that takes a command line
        (LAUNCHERS: chronic, caffeinate, script, watch, parallel, arch, …). su, doas,
        pkexec, run0 and `osascript … with administrator privileges` too. Arguments
        anywhere else only mention it and pass (`which sudo`, `command -v sudo`,
        `git checkout -b fix/sudo`, `rg sudo`). Not covered: a command word built by
        brace expansion or at run time (`{sudo,ls}`, `su${x}do`), sudo inside code a
        here-string hands to a shell (`bash <<< 'sudo x'`), and
        AppleScript or JXA asking for privileges another way. Formerly the settings rule
        Bash(sudo:*)."""
        if not words:
            return None
        # unwrap() strips wrappers such as command and env, so look at the raw first word:
        # `command -v sudo` looks a name up, `command sudo rm -v x` runs it.
        first = posixpath.basename(words[0]).casefold() if words[0] else None
        if first == "command" and len(words) > 1 and words[1] and SHORT_LOOKUP.fullmatch(words[1]):
            return None
        base = posixpath.basename(name).casefold() if name else None
        # Words that name a program to run: the leading wrappers and the command itself,
        # plus what xargs, find -exec, fd -x, a wrapper unwrap() does not know (noglob,
        # builtin, exec -a) or env -S launches. Arguments elsewhere only mention it
        # (`which sudo`, `git checkout -b fix/sudo`, `rg sudo`).
        launched = list(words if name is None else words[: len(words) - len(args)])
        launched += launched_programs(first, base, words, args)
        root_tool = None
        for word in launched:
            if word is None:
                continue
            for expanded in expand_braces(word):
                program = posixpath.basename(expanded.lstrip("=")).casefold()
                if program == "sudo":
                    return "sudo runs a command as root"
                if program in ROOT_TOOLS and root_tool is None:
                    root_tool = program
        if root_tool:
            return f"{root_tool} runs a command as another user"
        if base == "osascript" and any(
            a is not None
            and re.search(r"administrator\s*privileges", a, re.IGNORECASE)
            for a in args
        ):
            return "osascript asks for administrator privileges"
        return None

    def local(self, words, assignments, redirects, data, words_seen):
        for known in self.may_run(words):
            # Only adds: what the words as written ask for, and where they move the shell, stays.
            with self.child():
                self.local(known, assignments, redirects, data, words_seen)
        name, args = unwrap(words)
        # sudo anywhere among the leading wrappers (`sudo x`, `env A=1 sudo x`, `timeout 5 sudo
        # x`, a bare `sudo -v`): formerly the settings rule Bash(sudo:*), moved here so the
        # dialog can carry a reading.
        root = self.privilege(words, name, args)
        if root:
            self.decisions.ask(root)
        if name is None:
            # `exec 3> f`, `exec >f` and a command named only at run time still open
            # their redirects.
            self.redirect_writes(
                (words[0] if words else None) or "a redirect", redirects, data
            )
            self.redirect_reads(
                (words[0] if words else None) or "a redirect", redirects, data
            )
            if None in words:
                self.call_any(words_seen)
            return
        while name in {"builtin", "--"} and args and args[0] is not None:
            name, args = args[0], args[1:]
        before, prefixed = self.at, len(words) > len(args) + 1
        if isinstance(words, Words) and (name == "shift" or name == "set" and args[:1] == ["--"]):
            self.arguments = self.shifted(words, args)
        if name in self.functions:
            known = words.held(len(words) - len(args)) if isinstance(words, Words) else None
            self.call(name, words_seen, known)
            if prefixed:
                # `env go` and `nohup go` find no function.
                self.at, self.failed = self.at | before, self.failed | before
        elif name in {"exit", "return", "break", "continue"}:
            self.leave(name, args)
            if prefixed:
                # `env exit` leaves nothing, `builtin exit` does.
                self.at = before
        base = posixpath.basename(name)
        self.prod_assignments(assignments, words, base, args)
        if base == "gcloud" and any(a in {"auth", "config"} for a in args):
            self.decisions.identity = True
        if base in {"cd", "pushd", "popd"} and (prefixed or name not in self.functions):
            self.redirect_writes(base, redirects, data)
            self.redirect_reads(base, redirects, data)
            before = self.at
            if base == "popd":
                # The directory stack is not tracked.
                self.at, self.failed = self.lost(), before
            else:
                self.change_directory(args, base)
            if "command" in words[: len(words) - len(args) - 1]:
                # zsh runs `command cd` as a program, which moves nothing.
                self.at, self.failed = self.at | before, self.failed | before
            return
        if base == "mkdir":
            for operand in positional(args, set("m"), {"--mode"}):
                if operand is not None:
                    self.created |= self.absolutes(operand) - {None}
        # GIT_DIR/GIT_WORK_TREE point git at another repository than the directory.
        elsewhere = any(n in {"GIT_DIR", "GIT_WORK_TREE"} for n, _ in assignments) or any(
            w is not None and w.startswith(("GIT_DIR=", "GIT_WORK_TREE=")) for w in words
        )
        if base in SHELLS:
            code = shell_code(args)
            if code is DYNAMIC:
                self.decisions.ask(f"{base} -c runs code built at run time")
                code = None
            elif code is None and self.has_stdin(redirects, data):
                # The words a runner launches are a plain list without tails.
                tails = getattr(words, "tails", [None] * len(words))
                if script_on_stdin(args, tails[len(words) - len(args) :]):
                    code = self.heredoc_body(redirects, data)
            self.own_shell(code, words_seen, elsewhere)
        elif base == "eval" and args and all(a is not None for a in args):
            self.failed = self.nested(" ".join(args), words_seen)
        elif base == "trap" and len(args) > 1:
            code = args[1] if args[0] == "--" else args[0]
            self.traps.append((code, words_seen, self.functions))
        elif base in {"xargs", "gxargs"} and xargs_command(args):
            # Its operands come from stdin.
            self.launched([*xargs_command(args), None], (), data, words_seen, assignments)
        if base == "git":
            replaced = any(n in GIT_CONFIG_ENV for n, _ in assignments) or any(
                w is not None and w.split("=", 1)[0] in GIT_CONFIG_ENV for w in words
            )
            self.git(args, elsewhere, replaced, word_texts(words, args))
        elif base == "ssh":
            self.ssh(args, redirects, data, words_seen)
        elif base in {"scp", "rsync"}:
            self.copy_to_host(base, args)
        elif base == "mise":
            self.mise(args, words_seen, redirects, data)
        elif "--help" in args and base in CLOUD_VERB_FIRST | {
            "aws",
            "terraform",
            "tofu",
        }:
            pass
        elif base in {"terraform", "tofu"}:
            self.terraform(base, args)
        elif base == "aws":
            self.aws(args)
        elif base == "gcloud" and self.gcloud_ssh(args, word_texts(words, args), redirects, data):
            pass
        elif base in CLOUD_VERB_FIRST:
            self.cloud(base, args, words, assignments)
        elif base == "curl":
            self.curl(args)
        if base not in {"mise"}:
            self.installers(base, args, words_seen, redirects, data)
        # The redirects are opened before a function or `eval` moves the shell.
        after, self.at = self.at, before
        self.credentials(base, args, self.only_shows(name, args, assignments, redirects, data))
        self.redirect_reads(base, redirects, data)
        self.prod_arguments(base, args, words)
        # unwrap returns a suffix of words, so the arguments' tails are the same suffix.
        tails = getattr(words, "tails", [])
        tails = tails[len(tails) - len(args) :] if len(tails) == len(words) else []
        self.switch_writes(base, args, redirects, data, tails)
        self.at = after

    def call(self, name, words_seen, args=None):
        """Read a function's body from where it is called, with its arguments when they are known
        and the body uses them."""
        (body, data), *replaced = self.functions[name]
        if replaced:
            with self.child():
                # Only adds, as in local().
                self.functions[name] = tuple(replaced)
                self.call(name, words_seen, args)
        outside = self.calling.get(name, ())
        if not ARGUMENT_USE.search(body.text):
            args = None
        elif outside and args is None:
            args = outside[-1]
        elif outside and args not in outside and len(args) >= len(outside[-1] or ()):
            # Called again from inside itself, and not with fewer (`run run terraform apply`): the
            # second such call has arguments that count as not known, so that it ends.
            again = any(len(calls) > 1 for calls in self.calling.values())
            args = None if self.guess or again else args
        key = body.id, self.at, bool(self.defining), bool(self.traps), len(self.created)
        key += args, self.fed, len(self.redefined), self.guess
        if key not in self.known:
            # A call of itself from the same places adds nothing.
            self.known[key] = self.at, self.at, frozenset(), body
            leaves, self.leaves = self.leaves, []
            broken, self.broken = self.broken, frozenset()
            walked, self.walked = self.walked, None
            self.returns.append(frozenset())
            outer = self.arguments, self.calling, self.body
            self.arguments, self.calling = (args,), {**self.calling, name: (*outside, args)}
            self.body = body
            failed = self.run(body, data, words_seen)
            self.arguments, self.calling, self.body = outer
            left = self.returns.pop()
            self.known[key] = self.at | left, failed | left, self.broken, body
            self.leaves, self.broken, self.walked = leaves, broken, walked
        self.at, self.failed, broken, _ = self.known[key]
        self.broken |= broken
        if self.leaves:
            self.leaves[-1] |= broken

    def call_any(self, words_seen):
        """A command named only at run time (`"$fn"`, `"$@"`) may be any function defined so far."""
        start = ends = failed = self.at
        guess, self.guess = self.guess, True
        for name in list(self.functions):
            self.at = start
            self.call(name, words_seen)
            ends, failed = ends | self.at, failed | self.failed
        self.at, self.failed, self.guess = ends, failed, guess

    def leave(self, name, args):
        """exit, return, break, continue: nothing behind it runs from here. `return` does nothing
        outside a function, and neither do the last two outside a loop; in a function that a loop
        calls they do nothing in bash 5, and leave that loop in bash 3.2 and zsh."""
        if name != "exit":
            around = self.returns if name == "return" else self.leaves
            if not around:
                if name != "return":
                    self.broken |= self.at
                return
            around[-1] |= self.at
            if name != "return" and args and args[0] != "1":
                # `break 2` leaves the loop around this one as well.
                around[:] = [places | self.at for places in around]
        self.at = frozenset()

    # -- human-controlled switches ---------------------------------------------------

    def redirect_targets(self, redirects, data, operators=WRITE_REDIRECTS):
        targets = []
        # `cat <<'EOF' > f` nests the file redirect inside the heredoc redirect.
        stack = list(redirects)
        while stack:
            redirect = stack.pop(0)
            if redirect.type in {"heredoc_redirect", "herestring_redirect"}:
                stack.extend(
                    c for c in redirect.named_children if c.type.endswith("redirect")
                )
                continue
            if redirect.type != "file_redirect":
                continue
            operator = next((c.type for c in redirect.children if not c.is_named), "")
            destination = redirect.child_by_field_name("destination")
            if operator in operators and destination is not None:
                targets.append(self.literal(destination, data))
        return targets

    def opens(self, redirects, data):
        """Whether a redirect opens a file. When that fails the command does not run."""
        operators = WRITE_REDIRECTS | READ_REDIRECTS
        return any(t != "/dev/null" for t in self.redirect_targets(redirects, data, operators))

    def redirect_reads(self, base, redirects, data):
        """Ask when an input redirect names a credential path, as a word would
        (`cat < ~/.aws/credentials`, `{ cmd; } < ~/.ssh/id_x`, `< ~/.netrc`). The script of a
        remote host names paths on that host: no local check there."""
        if self.remote:
            return
        self.credential_path(
            base, self.redirect_targets(redirects, data, READ_REDIRECTS)
        )

    def redirect_writes(self, base, redirects, data):
        self.ask_switches(base, self.redirect_targets(redirects, data))

    def switch_writes(self, base, args, redirects, data, tails=()):
        targets = self.redirect_targets(redirects, data)
        operands = [a for a in args if a is not None and not a.startswith("-")]
        if base in WRITE_ANY or (
            base in IN_PLACE
            and any(
                a is not None
                and (
                    a.startswith(("--in-place", "--inplace"))
                    # -i.bak, -i'', -Ei, perl -pi.orig: any short cluster reaching i.
                    or re.match(r"-[A-Za-z]*i", a) is not None
                )
                for a in args
            )
        ):
            targets += operands
        elif base in WRITE_LAST:
            explicit, created = (
                self.into_directory(args, base, tails)
                if base in COPY_INTO_DIRECTORY
                else (False, [])
            )
            if base == "rsync":
                operands = positional(args, RSYNC_SHORT_VALUES, RSYNC_LONG_VALUES)
            # With -t DIR the last operand is a source, not the destination.
            targets += created if explicit else operands[-1:] + created
        elif base == "dd":
            targets += [a[3:] for a in operands if a.startswith("of=")]
        if base in COPY_INTO_DIRECTORY - WRITE_LAST:
            targets += self.into_directory(args, tails=tails)[1]
        self.ask_switches(base, targets)

    def into_directory(self, args, base="cp", tails=()):
        """(-t given, paths cp/mv/install/ln/rsync create when the destination is a directory).

        `cp src ~/.claude/` writes ~/.claude/<basename of src>; `cp -t dir src` too.
        rsync has no -t DIR (its -t keeps times) and skips its value options' values.
        A cp/rsync source ending in / or /. copies the directory's contents: the
        destination is then a directory even when it does not exist yet (rsync creates
        it), and the names it receives are unknown, so they count as settings.json."""
        directory, explicit, operands, index = None, False, [], 0
        tails = list(tails) if len(tails) == len(args) else [None] * len(args)
        # Static last component of each operand known only at run time (`$O/HEAD`).
        operand_tails = []
        if base == "rsync":
            operands, index = (
                positional(args, RSYNC_SHORT_VALUES, RSYNC_LONG_VALUES),
                len(args),
            )
            operand_tails = [None] * len(operands)
        while index < len(args):
            value = args[index]
            index += 1
            if value is None or not value.startswith("-") or value == "-":
                operands.append(value)
                operand_tails.append(tails[index - 1])
            elif value == "--":
                operands += args[index:]
                operand_tails += tails[index:]
                break
            elif value.startswith("--target-directory"):
                explicit = True
                if "=" in value:
                    directory = value.split("=", 1)[1]
                elif index < len(args):
                    directory = args[index]
                    index += 1
            elif not value.startswith("--"):
                cluster = re.match(r"-[A-Za-z]*?t(.*)", value)
                if cluster:
                    explicit = True
                    if cluster.group(1):
                        directory = cluster.group(1)
                    elif index < len(args):
                        directory = args[index]
                        index += 1

        def contents(source):
            return base in COPY_CONTENTS and (
                source.endswith(("/", "/.")) or source == "."
            )

        sources = operands
        if not explicit:
            if len(operands) < 2 or operands[-1] is None:
                return False, []
            directory, sources = operands[-1], operands[:-1]
            if (
                not directory.endswith("/")
                and not any(p and os.path.isdir(p) for p in self.absolutes(directory))
                and not any(s is not None and contents(s) for s in sources)
            ):
                return False, []
        if directory is None:
            return explicit, []
        directory = directory.rstrip("/") or "/"
        source_tails = operand_tails if explicit else operand_tails[:-1]
        found = []
        for source, tail in zip(sources, source_tails, strict=True):
            # A file whose name is only known at run time could be settings.json, and
            # so could anything inside a directory whose contents are copied. A run-time
            # prefix with a spelled-out last component (`$O/HEAD`) still names the file.
            if source is None:
                name = tail or "settings.json"
            elif contents(source):
                name = "settings.json"
            else:
                name = posixpath.basename(source.rstrip("/"))
            if name:
                found.append(posixpath.join(directory, name))
        return explicit, found

    def ask_switches(self, base, targets):
        for target in targets:
            if target is None:
                continue
            # Where a relative path lands is unknown after an untracked cd; a settings
            # file name is enough to ask then.
            if any(
                human_switch(path)
                or path is None
                and posixpath.basename(target).casefold() in SETTINGS_NAMES
                for path in self.absolutes(target)
            ):
                self.decisions.ask(
                    f"{base} writes {target}, a Claude setting or hook switch the user "
                    "controls"
                )
                return

    def change_directory(self, args, base="cd"):
        """cd or pushd from each place the shell may be in. A directory that is there now is reached.
        One that the call creates may also fail to come to be (a clone without a network), even if
        an old one is there now, which the call may remove first. One that is missing may be a glob,
        `~user` or made out of sight, so where the shell is then is unknown; but if it is there from
        another of the places, this is the one where the cd fails. From a place that is not known
        the cd may do either."""
        target = next((a for a in args if a is None or not a.startswith("-")), None)
        if (
            args[-1:] == ["-"]
            or (target is None and args and args[-1] is None)
            or (base == "pushd" and (target is None or target.startswith("+")))
        ):
            # cd - ($OLDPWD) and pushd without a directory or with +N use the directory
            # stack, which is not tracked.
            self.at, self.failed = self.lost(), self.at
            return
        reached, missed = set(), set()
        for place, elsewhere in self.at:
            there = self.seen_from(place, HOME if target is None else target)
            found = there is not None and os.path.isdir(there)
            made = there is not None and self.is_created(there)
            if found or made or there is None:
                reached.add((there, elsewhere))
            if made or not found:
                missed.add((place, elsewhere))
        self.at, self.failed = frozenset(reached) or self.lost(), frozenset(missed)

    # -- H4: git ---------------------------------------------------------------------

    def git(self, args, elsewhere=False, replaced=False, texts=()):
        sub, rest = git_parts(args, None)[1:]
        if sub is None:
            # A subcommand that cannot be told may be one that runs the hooks: a hook option
            # spelled out before it asks, unless it is core.hooksPath=/dev/null.
            self.git_hooks(args, None, [], set(), texts)
            # `git --git-dir="$X" reset --hard`: what looks like a discard behind a word known
            # only at run time.
            for index, word in enumerate(args if None in args else []):
                if word in {"checkout", "restore", "reset", "switch", "stash"}:
                    rest = args[index + 1 :]
                    operation = git_discard(word, rest, {a for a in rest if a is not None})
                    if operation is not None:
                        self.discard({None}, operation, False)
                    break
            return
        repos = {
            None if elsewhere or other else git_parts(args, place)[0] for place, other in self.at
        }
        for repo in repos - {None}:
            self.record_created(repo, sub, rest)
        flags = {a for a in rest if a is not None}
        if replaced and sub in HOOKED:
            self.decisions.ask(
                f"git {sub} with GIT_CONFIG_* set may drop the configured git hooks"
            )
        self.git_hooks(args, sub, rest, flags, texts)
        if (
            sub == "worktree"
            and rest[:1] == ["remove"]
            and ({"-f", "--force"} & flags or any(short_cluster(a, "f") for a in rest))
        ):
            self.decisions.deny(
                "git worktree remove --force discards the worktree's uncommitted and "
                "untracked files. Run `git worktree remove <path>` without --force; if git "
                "refuses because of local changes, stop and ask the user what to keep"
            )
            return
        if sub == "clean" and (
            "--force" in flags or any(short_cluster(a, "f") for a in rest)
        ):
            self.decisions.ask(
                "git clean -f deletes untracked files that no snapshot can keep"
            )
            return
        operation = git_discard(sub, rest, flags)
        if operation is None:
            return
        self.discard(repos, operation, moves_branch(sub, rest))

    def discard(self, repos, operation, moves):
        """Note a git command that discards work in one of these repositories, None for one that is
        not known."""
        found = set()
        for repo in repos:
            fresh = repo is not None and self.is_created(repo)
            # `mkdir new && cd new && git reset --hard` reaches the repository around it, and so may
            # one behind a `git clone` that fails.
            while fresh and not os.path.isdir(repo):
                repo = posixpath.dirname(repo)
            found.add((repo, fresh))
        self.decisions.discards.append((found, operation, moves, self.defining[:1]))

    def git_hooks(self, args, sub, rest, flags, texts):
        """Skipping or rerouting git hooks (main-pre-push among them) asks."""
        if sub in HOOKED and "--no-verify" in flags:
            self.decisions.ask(f"git {sub} --no-verify skips the git hooks")
            return
        if sub == "commit" and any(short_cluster(a, "n") for a in rest):
            self.decisions.ask("git commit -n skips the git hooks")
            return
        options = []
        for index, value in enumerate(args):
            if value == sub and (index == 0 or args[index - 1] not in GIT_VALUE_OPTIONS):
                break
            if value == "-c" and index + 1 < len(args):
                # `-c "user.email=$E"`: which setting it is can be read.
                key = SPELLED_KEY.match(texts[index + 1] or "")
                # An included file may hold any setting.
                known = key and not key[1].lower().startswith("include")
                known = known and not isinstance(texts[index + 1], Loose)
                options.append(key[1] if known else args[index + 1])
            elif value is not None and value.startswith("--config-env="):
                options.append(value.removeprefix("--config-env="))
            elif value == "--config-env" and index + 1 < len(args):
                options.append(args[index + 1])
        # With a subcommand known only at run time, only a hook option in plain sight counts.
        unseen = sub is not None and None in options
        hooks = [
            o
            for o in options
            if o is not None and o.split("=", 1)[0].lower().startswith(HOOK_KEYS)
        ]
        if unseen or hooks:
            # core.hooksPath=/dev/null on a subcommand that runs no commit-side or
            # push-side hook only keeps the owner's hooks from firing a second time on
            # a scratch checkout. Any other value may point at hooks of its own (the
            # post-checkout of switch/checkout/clone/worktree add would run them).
            quiet = (
                sub is None or sub in HOOK_FREE or (sub == "worktree" and rest[:1] == ["add"])
            ) and not unseen and all(
                o.partition("=")[0].lower() == "core.hookspath"
                and o.partition("=")[2] == "/dev/null"
                for o in hooks
            )
            if not quiet:
                self.decisions.ask("git -c changes which git hooks run")
                return
        if sub == "config":
            # git stops reading options at the first operand: a dashed word after the key
            # is its new value (`git config core.hooksPath --global` stores "--global").
            start, leading = 0, set()
            while start < len(rest) and (rest[start] is None or rest[start].startswith("-")):
                leading.add(rest[start])
                start += 2 if rest[start] in GIT_CONFIG_VALUE_OPTIONS else 1
            operands = rest[start:]
            reads = GIT_CONFIG_READS & (leading | set(operands[:1]))
            # `git config core.hooksPath` prints the setting; with a value it sets it.
            lookup = len(operands) == 1 and leading <= GIT_CONFIG_PLAIN_FLAGS
            if not (reads or lookup) and any(
                a is not None and a.lower().startswith(HOOK_KEYS) for a in rest
            ):
                self.decisions.ask("git config changes which git hooks run")

    def record_created(self, repo, sub, rest):
        """Remember the directory git clone/init/worktree add creates."""
        target = None
        if sub == "clone":
            operands = positional(rest, set("bocj"), GIT_CLONE_VALUES)
            if len(operands) > 1:
                target = operands[1]
            elif operands and operands[0] is not None:
                name = operands[0].rstrip("/").rsplit("/", 1)[-1].rsplit(":", 1)[-1]
                target = name.removesuffix(".git")
        elif sub == "init":
            operands = positional(rest, set("b"), GIT_INIT_VALUES)
            target = operands[0] if operands else "."
        elif sub == "worktree" and rest[:1] == ["add"]:
            operands = positional(rest[1:], set("bB"), {"--reason"})
            target = operands[0] if operands else None
        if target:
            self.created.add(posixpath.normpath(posixpath.join(repo, expand_home(target))))

    # -- H1: prod over ssh, scp/rsync, script arguments --------------------------------

    def ssh(self, args, redirects, data, words_seen):
        host, remote, dynamic, no_session = ssh_target(args)
        if no_session:
            return
        prod_hosts = self.targets.get("ssh_hosts", [])
        if host is None:
            if not dynamic:
                return
            named = sorted(
                w for w in words_seen if matches(w.rsplit("@", 1)[-1], prod_hosts)
            )
            if not named:
                return
            host = named[0]
        elif not matches(host, prod_hosts):
            return
        self.prod_session(host, remote, redirects, data)

    def prod_session(self, host, remote, redirects, data, hops=True):
        remote_check = Remote(self, host, hops)
        if not remote:
            if self.has_stdin(redirects, data):
                body = self.heredoc_body(redirects, data)
                if body is None:
                    self.decisions.ask(
                        f"a script is piped into an ssh session on prod host {host}"
                    )
                else:
                    remote_check.script(body)
            else:
                self.decisions.ask(f"interactive ssh session on prod host {host}")
            return
        if any(w is None for w in remote):
            self.decisions.ask(
                f"ssh to prod host {host} with a command built at run time"
            )
            return
        command = " ".join(remote)
        if self.has_stdin(redirects, data) and reads_stdin_script(command):
            body = self.heredoc_body(redirects, data)
            if body is None:
                self.decisions.ask(
                    f"a script is piped into an ssh session on prod host {host}"
                )
                return
            remote_check.script(body)
            return
        remote_check.script(command)

    def gcloud_ssh(self, args, texts, redirects, data):
        """`gcloud compute ssh` judged like ssh, or asked about as a cloud change when it cannot be.
        False for every other command. VM names seldom follow ssh_hosts, so a prod value anywhere
        in the name of the VM or its project counts too, also inside a word (`web-prod01`)."""
        target = gcloud_ssh_target(args, texts)
        anywhere = [f"*{value.lower()}*" for value in self.targets.get("values", []) if value]
        if target is None or not anywhere:
            named = [a for a in positional(args, set(), CLOUD_VALUE_OPTIONS) if a is not None]
            if named[:2] != ["compute", "ssh"]:
                return False
            # cloud() finds no verb behind a run-time word (`gcloud --project="$P" compute ssh`).
            self.decisions.ask("gcloud ssh changes cloud or account state")
            return True
        host, project, remote = target
        if matches(host, self.targets.get("ssh_hosts", [])) or any(
            matches(name.lower(), anywhere) for name in (host, project)
        ):
            # What lies behind such a VM is likely production too, whatever it is called.
            self.prod_session(host, remote, redirects, data, hops=False)
        return True

    def copy_to_host(self, base, args):
        if base == "scp":
            operands = positional(args, SCP_VALUE_OPTIONS)
        else:
            operands = positional(args, RSYNC_SHORT_VALUES, RSYNC_LONG_VALUES)
        if len(operands) < 2:
            return
        destination = operands[-1]
        if destination is None or ":" not in destination:
            return
        host = destination.split(":", 1)[0].rsplit("@", 1)[-1]
        if matches(host, self.targets.get("ssh_hosts", [])):
            self.decisions.ask(f"{base} writes to prod host {host}")

    @staticmethod
    def rollout(base, args, extra=()):
        """True when the command names a rollout action in its executable (deploy.sh),
        an operand (kubectl -n api rollout, bash scripts/deploy.sh) or a runner task.

        Operands count by their last path component, so scripts/deploy.sh names deploy.
        install, up and push count only as task names: as plain words they are local
        work (NODE_ENV=production npm install, npm run build -- --out dist/up).
        """
        operands = [a for a in positional(args, set(), PROD_OPTIONS) if a is not None]
        tasks = task_names(base, operands)
        tokens = set()
        for word in [base, *(o for o in operands if o not in tasks), *extra]:
            tokens |= words_of(posixpath.basename(word.rstrip("/")))
        task_tokens = set().union(*(words_of(t) for t in tasks)) if tasks else set()
        return bool(
            tokens & (DEPLOY_ACTIONS - {"install", "up", "push"})
            or task_tokens & DEPLOY_ACTIONS
        )

    # A prod environment value alone is often a local build flavour (NODE_ENV=production
    # npm run build, webpack --env production); it asks only next to a rollout action.

    def prod_assignments(self, assignments, words, base, args):
        values = self.targets.get("values", [])
        for name, value in assignments:
            if (
                name
                and PROD_ASSIGNMENT.fullmatch(name)
                and matches(value, values)
                and self.rollout(base, args, [name])
            ):
                self.decisions.ask(f"{name}={value} targets prod: {summary(words)}")

    def prod_arguments(self, base, args, words):
        values = self.targets.get("values", [])
        for index, arg in enumerate(args):
            if arg is None:
                continue
            option, equals, value = arg.partition("=")
            if option == "--target" and base in BUILD_TARGET_COMMANDS:
                continue
            if option in PROD_OPTIONS and self.rollout(base, args):
                candidate = (
                    value
                    if equals
                    else (args[index + 1] if index + 1 < len(args) else None)
                )
                if matches(candidate, values):
                    self.decisions.ask(
                        f"{option} {candidate} targets prod: {summary(words)}"
                    )
                    return
        operands = [a for a in positional(args, set(), PROD_OPTIONS) if a is not None]
        tasks = task_names(base, operands)
        if tasks:
            # A prod token alone is often a local build flavour (build:prod); only tasks
            # that also name a rollout action (deploy:prod, just deploy prod) ask.
            tokens = set().union(*(words_of(t) for t in tasks))
            if tokens & set(values) and tokens & DEPLOY_ACTIONS:
                self.decisions.ask(
                    f"task {' '.join(tasks)} targets prod: {summary(words)}"
                )
                return
        if base in RUNNERS:
            # make deploy ENV=prod passes the assignment as an argument.
            for operand in operands:
                name, equals, value = operand.partition("=")
                if (
                    equals
                    and PROD_ASSIGNMENT.fullmatch(name)
                    and matches(value, values)
                    and self.rollout(base, args, [name])
                ):
                    self.decisions.ask(f"{operand} targets prod: {summary(words)}")
                    return

    # -- H8: cloud mutations -------------------------------------------------------------

    def cloud(self, base, args, words=(), assignments=()):
        if base == "bq" and bq_writes(args):
            self.decisions.ask("bq query may change data (not a plain SELECT/WITH)")
            return
        verb = first_verb(args)
        texts = word_texts(words, args)
        if verb is None or base == "cf" and cf_only_shows(args, texts):
            return
        calls_decide = base == "gcloud" and self.sql_of_call(texts)
        if base == "gcloud" and reads_sql(args, texts) or calls_decide and not self.defining:
            return
        reason = f"{base} {verb} changes cloud or account state"
        if base != "gcloud":
            self.decisions.ask(reason)
            return
        facts = {gcloud_facts(words, assignments, place) for place, _ in self.at}
        state, project = facts.pop() if len(facts) == 1 else ("hard", None)
        record = {
            "state": state,
            "project": project,
            "summary": gcloud_command_name(words),
        }
        if calls_decide:
            self.uncalled.append((self.defining[-1], reason, record))
        else:
            self.decisions.ask_cloud(reason, record)

    def sql_of_call(self, texts):
        """Whether the calls of the function a command stands in decide about its SQL
        (`q() { gcloud sql instances execute-sql i --sql="$1"; }`): each is read with its arguments
        filled in. In a definition that holds until the end, when a function that nothing here
        called asks; in a call whose argument is not known it does not, nor in a function that may
        change its arguments."""
        if self.body is None or re.search(rb"\b(?:shift|set)\b", self.body.text):
            return False
        for text in texts:
            found = text and text.startswith("--sql=") and ARGUMENT_WORD.fullmatch(text)
            if found and (one := found["one"] or found["long"]):
                return bool(self.defining) or all(
                    known is not None and known_sql(known, int(one)) for known in self.arguments
                )
        return False

    def aws(self, args):
        if any(a is not None and a.split("=", 1)[0] == "--generate-cli-skeleton" for a in args):
            # Prints the parameters of the operation; no request is sent.
            return
        # Read operations are a small, regular set; everything else changes state.
        operands = positional(args, set(), AWS_GLOBAL_VALUES)
        if len(operands) < 2:
            return
        service, operation = operands[0], operands[1]
        if service is None or operation is None:
            self.decisions.ask("aws with a service or operation built at run time")
            return
        if service == "s3":
            write = operation not in {"ls", "presign"}
        else:
            write = not (
                operation in AWS_READ_OPERATIONS
                or operation.startswith(AWS_READ_PREFIXES)
            )
        if write:
            self.decisions.ask(f"aws {service} {operation} changes cloud state")

    def terraform(self, base, args):
        operands = [a for a in args if a is not None and not a.startswith("-")]
        if not operands:
            return
        if (
            operands[0] in TF_WRITE
            or (
                operands[0] == "state"
                and len(operands) > 1
                and operands[1] in TF_STATE_WRITE
            )
            or (
                operands[0] == "workspace"
                and len(operands) > 1
                and operands[1] in {"new", "delete"}
            )
        ):
            self.decisions.ask(
                f"{base} {' '.join(operands[:2])} changes infrastructure state"
            )

    def curl(self, args):
        # A cloud host in a body or header (an S3 xmlns) is not where the request goes, unless the
        # URL is only known at run time.
        urls, text = [], False
        for index, arg in enumerate(args):
            if arg == "--" and not text:
                urls += args[index + 1 :]
                break
            if not text and (arg or "").split("=", 1)[0] not in CURL_TEXT:
                urls.append(arg)
            text = not text and arg in CURL_TEXT
        known = args if None in urls else urls
        if not any(a is not None and CLOUD_API.search(a) for a in known):
            return
        method = None
        for index, arg in enumerate(args):
            if arg is None:
                continue
            if arg in {"-X", "--request"} and index + 1 < len(args):
                method = (args[index + 1] or "").upper()
            elif arg.startswith("-X") and len(arg) > 2:
                method = arg[2:].upper()
            elif arg.startswith("--request="):
                method = arg.split("=", 1)[1].upper()
        data = any(
            a is not None
            and (
                a in CURL_DATA
                or a.startswith(tuple(f + "=" for f in CURL_DATA if f.startswith("--")))
            )
            for a in args
        )
        if method in CURL_WRITE_METHODS or (data and method not in {"GET", "HEAD"}):
            self.decisions.ask("curl writes to a cloud provider API")

    # -- H9: installers and package runners ------------------------------------------------

    def installers(self, base, args, words_seen, redirects=(), data=b""):
        # The subcommand after global options and their values (`pnpm --filter web add
        # x`, `npm --prefix web install x`, `uv --directory svc add x`).
        if args and all(
            a in INFO_FLAGS and (a != "-V" or base in {"uvx", "aubx"}) for a in args
        ):
            # `uvx --version`, `npx --help`: the tool prints its version or usage and
            # exits; no package is fetched and nothing is launched.
            return
        start = subcommand_index(base, args)
        operands = [a for a in args[start:] if a is None or not a.startswith("-")]
        sub = operands[0] if operands else None
        if base == "yarn" and sub == "workspace" and len(operands) > 2:
            # yarn workspace NAME add x: the command after the workspace name.
            operands = operands[2:]
            sub = operands[0]
        flags = {a for a in args if a is not None and a.startswith("-")}
        global_install = bool({"-g", "--global"} & flags)
        reason = None
        # One-shot runners (EPHEMERAL above): the words they launch, or None when that
        # cannot be told. Left at NOT_EPHEMERAL for installs that change the machine.
        launched = NOT_EPHEMERAL
        if base in {"npx", "bunx", "aubx", "pnpx", "uvx"}:
            reason = f"{base} downloads and runs a package"
            launched = runner_launch(args)
        elif base == "npm" and sub in {"exec", "x"}:
            reason = f"npm {sub} downloads and runs a package"
            launched = runner_launch(args_after(args, sub))
        elif base == "npm" and sub in {
            "install",
            "i",
            "in",
            "ins",
            "inst",
            "insta",
            "instal",
            "isnt",
            "isnta",
            "isntal",
            "isntall",
            "add",
        }:
            if global_install or len(operands) > 1:
                reason = "npm install adds a new package"
        elif (
            base == "npm"
            and sub in {"create", "init", "innit"}
            and runner_launch(args_after(args, sub)) is not None
        ):
            # npm create vite / npm init vite runs the create-vite package; a bare
            # `npm init` (also `npm init -w packages/a -y`) only writes package.json.
            reason = f"npm {sub} downloads and runs a package"
            launched = runner_launch(args_after(args, sub))
        elif base in {"pnpm", "yarn", "bun", "aube"} and sub == "create":
            reason = f"{base} create downloads and runs a package"
            launched = runner_launch(args_after(args, sub))
        elif base == "pnpm" and sub == "dlx":
            reason = "pnpm dlx downloads and runs a package"
            if any(a in RUNNER_CODE_OPTIONS for a in args[: args.index("dlx")] if a):
                # pnpm --shell-mode dlx 'cmd': a shell string, whatever follows.
                launched = None
            else:
                launched = runner_launch(args_after(args, sub))
        elif base in {"pnpm", "yarn", "bun", "aube"} and sub == "add":
            reason = f"{base} add installs a new package"
        elif (
            base in {"pnpm", "bun", "aube"}
            and sub in {"install", "i"}
            and (global_install or len(operands) > 1)
        ):
            reason = f"{base} install adds a new package"
        elif base == "yarn" and sub in {"dlx", "global"}:
            reason = f"yarn {sub} installs or runs a new package"
            if sub == "dlx":
                launched = runner_launch(args_after(args, sub))
        elif base in {"bun", "aube"} and sub == "x":
            reason = f"{base} x downloads and runs a package"
            launched = runner_launch(args_after(args, sub))
        elif base == "brew" and sub in {"install", "reinstall", "upgrade", "tap"}:
            reason = f"brew {sub} installs software"
        elif (
            # Options, with values, may come before install (pip --index-url U install,
            # python -m pip -q install), so look for install anywhere.
            base in {"pip", "pip3"}
            and "install" in args
            and pip_adds(args)
            or (
                re.fullmatch(r"python[0-9.]*", base)
                and args[:2] == ["-m", "pip"]
                and "install" in args[2:]
                and pip_adds(args[2:])
            )
        ):
            reason = "pip install adds packages"
        elif base == "uv" and (
            (
                sub == "pip"
                and "install" in operands[1:2]
                and pip_adds(args[args.index("pip") + 1 :])
            )
            or sub == "add"
            or (sub == "tool" and operands[1:2] and operands[1] in {"install", "run"})
            or (
                sub == "run"
                and any(
                    a.split("=", 1)[0] in UV_RUN_FETCH_OPTIONS
                    for a in leading_options(args_after(args, "run"))
                )
            )
        ):
            reason = f"uv {sub} installs or runs a new package"
            if sub == "tool" and operands[1] == "run":
                # uv tool run is uvx spelled out.
                launched = runner_launch(args_after(args, "run"))
            elif sub == "run":
                # uv run --with x cmd: one-shot packages for this run; cmd is launched.
                launched = runner_launch(args_after(args, "run"), named=True)
        elif base == "pipx" and sub in {"install", "run", "inject"}:
            reason = f"pipx {sub} installs or runs a package"
        elif base == "cargo" and sub in {"install", "binstall"}:
            reason = f"cargo {sub} installs a crate"
        elif base == "go" and (
            sub == "install"
            or (sub == "run" and any(a and "@" in a for a in operands[1:]))
        ):
            reason = f"go {sub} downloads and builds a module"
            if sub == "run":
                # An exact version builds the same code every time: a one-shot runner.
                launched = go_run_launch(args_after(args, "run"))
        elif base == "gem" and sub == "install":
            reason = "gem install installs a gem"
        elif base == "nix" and sub in {"shell", "run"}:
            reason = f"nix {sub} fetches and runs a package"
            launched = nix_launch(sub, args_after(args, sub))
        elif (
            base == "nix"
            and sub == "profile"
            and operands[1:2] in (["install"], ["add"])
        ):
            reason = "nix profile install adds a package"
        elif base == "nix-shell" and (
            {"-p", "--packages"} & flags or any(short_cluster(a, "p") for a in args)
        ):
            reason = "nix-shell -p fetches packages"
        elif base == "nix-env" and (
            {"-i", "--install"} & flags or any(short_cluster(a, "i") for a in args)
        ):
            reason = "nix-env -i installs a package"
        if base == "nix" and sub == "develop":
            # nix develop builds the project's own dev shell (like nix-shell without
            # -p): not a runner, but what it runs (-c/--command, or a heredoc fed to
            # the interactive shell) is checked in every mode.
            developed = nix_launch("shell", args_after(args, sub))
            if developed is None:
                self.decisions.ask("nix develop runs a command built at run time")
            elif developed:
                self.launched(developed, redirects, data, words_seen)
            elif self.has_stdin(redirects, data):
                body = self.heredoc_body(redirects, data)
                if body is None:
                    self.decisions.ask("nix develop's shell reads commands from a file")
                else:
                    self.own_shell(body, words_seen)
        if base == "nix-shell":
            # nix-shell --run/--command 'cmd' runs cmd in the shell, -p or not.
            for index, a in enumerate(args):
                if a in {"--run", "--command"}:
                    code = args[index + 1] if index + 1 < len(args) else None
                    if code is None:
                        self.decisions.ask(f"nix-shell {a} runs code built at run time")
                    else:
                        self.own_shell(code, words_seen)
        if reason is None:
            return
        if launched is not NOT_EPHEMERAL and self.sandboxed:
            self.runner_launched(reason, launched, redirects, data, words_seen)
            return
        self.decisions.ask(reason)

    def runner_launched(self, reason, launched, redirects, data, words_seen):
        """Check what a sandboxed one-shot runner launches, with the runner's own
        redirects: `npx -p x bash <<'EOF'` feeds the heredoc to bash. An interactive
        shell with no command (`nix shell nixpkgs#x`, `mise x tool`) reads its commands
        from that stdin."""
        if launched is None:
            self.decisions.ask(f"{reason}, and which command it runs cannot be told")
        elif isinstance(launched, Alternatives):
            for reading in launched:
                self.launched(reading, redirects, data, words_seen)
        elif launched:
            # The runner itself passes; what it launches is checked like any command.
            self.launched(launched, redirects, data, words_seen)
        elif self.has_stdin(redirects, data):
            body = self.heredoc_body(redirects, data)
            if body is None:
                self.decisions.ask(f"{reason}, and its shell reads commands from a file")
            else:
                self.own_shell(body, words_seen)

    def mise(self, args, words_seen, redirects=(), data=b""):
        # Global options with values come first (`mise -C infra x -- terraform …`).
        args = args[subcommand_index("mise", args) :]
        operands = [a for a in args if a is None or not a.startswith("-")]
        sub = operands[0] if operands else None
        if sub in {"exec", "x", "use", "u", "install", "i"}:
            split = args.index("--") if "--" in args else len(args)
            specs = [
                a for a in args[:split] if a is not None and not a.startswith("-")
            ][1:]
            backend = [s for s in specs if ":" in s]
            # exec/x only fetch into mise's install cache for this one run; inside the
            # Claude Code sandbox that passes like the other one-shot runners. use and
            # install still ask: they pin or keep the tool.
            if backend and not (sub in {"exec", "x"} and self.sandboxed):
                self.decisions.ask(
                    f"mise {sub} {backend[0]} fetches a package from a backend"
                )
            if sub not in {"exec", "x"}:
                return
            code = mise_command_option(args[:split])
            if code is not False:
                # mise x tool -c 'terraform destroy': a shell string.
                if code is None:
                    self.decisions.ask(f"mise {sub} -c runs code built at run time")
                else:
                    self.own_shell(code, words_seen)
            elif split < len(args):
                inner = args[split + 1 :]
                self.launched(inner, redirects, data, words_seen)
            else:
                # No command: mise exec starts a shell, which reads any stdin.
                self.runner_launched(f"mise {sub}", [], redirects, data, words_seen)

    # -- H7: credentials -------------------------------------------------------------------

    def credential_path(self, base, words):
        """Ask for the first word that names a credential path (CREDENTIAL_PATHS minus
        CREDENTIAL_EXCEPTIONS). Case-folded and without the firmlink, like credential_read:
        `cat ~/.KUBE/config` and /System/Volumes/Data/Users/x/.aws are the real files."""
        words = [word for word in words if word is not None]
        if not words:
            return
        roots = credential_roots()
        allowed = credential_exceptions()

        def under(path, prefixes):
            return any(path == r or path.startswith(r + "/") for r in prefixes)

        for arg in words:
            path = arg.split("=", 1)[-1] if arg.startswith("-") else arg
            # `~/.ssh/config.d/../id_x` is ~/.ssh/id_x, as Read sees it.
            if any(
                under(p, roots) and not under(p, allowed)
                for path in self.absolutes(path)
                if path is not None and not exception_holds(path)
                for p in path_aliases(path)
            ):
                self.decisions.ask(f"{base} touches credential path {arg}")
                return

    def only_shows(self, name, args, assignments, redirects, data):
        """Whether the command shows the paths it is given to the reader, and to nothing that may
        open them."""
        stores = name == "printf" and args and (args[0] is None or args[0].startswith("-v"))
        return (
            posixpath.basename(name) in NAMES_ONLY
            and posixpath.dirname(name) in {"", "/bin", "/usr/bin"}
            and not any(variable == "PATH" for variable, _ in assignments)
            and not (stores or self.fed or self.keeps_output(redirects, data))
        )

    def credentials(self, base, args, shown=False):
        if not shown:
            self.credential_path(base, args)
        operands = [a for a in args if a is not None and not a.startswith("-")]
        token = (
            (base == "gh" and operands[:2] == ["auth", "token"])
            or (
                base == "gcloud"
                and "auth" in operands
                and any(o.startswith("print-") for o in operands)
            )
            or (
                base == "security"
                and operands[:1]
                and operands[0] in {"find-generic-password", "find-internet-password"}
            )
            or (
                base == "aws"
                and (
                    operands[:2] == ["configure", "get"]
                    or bool(AWS_SECRET_OPERATIONS & set(operands))
                    or (
                        "--with-decryption" in args
                        and any(o.startswith("get-parameter") for o in operands)
                    )
                )
            )
            or (base == "gcloud" and "secrets" in operands and "access" in operands)
            or (base == "az" and operands[:2] == ["account", "get-access-token"])
            or (base == "op" and operands[:1] and operands[0] in {"read", "item"})
            or (base == "bw" and operands[:1] == ["get"])
            or (
                base == "sops"
                and ({"-d", "--decrypt"} & set(args) or operands[:1] == ["decrypt"])
            )
            or (base == "age" and {"-d", "--decrypt"} & set(args))
            or (base == "doppler" and operands[:1] == ["secrets"])
        )
        # security (the macOS keychain) is left out: how it treats --help after its
        # operands is unverified, and testing it touches the keychain.
        if token and not (base != "security" and help_only(args)):
            self.decisions.ask(f"{base} reads a credential or secret")


class Remote:
    """Read-only check of a command that runs on a prod host."""

    def __init__(self, shell, host, hops=True):
        self.shell = shell
        self.host = host
        self.hops = hops
        self.nesting = 0
        self.words_seen = set()

    def script(self, code):
        if self.nesting >= MAX_NESTING:
            self.shell.decisions.ask(f"nested remote code on prod host {self.host}")
            return
        parsed = self.shell.parse(code)
        if parsed is None:
            self.shell.decisions.ask(
                f"unparseable remote command on prod host {self.host}"
            )
            return
        root, data = parsed
        if self.writes_files(root, data):
            self.shell.decisions.ask(
                f"remote command writes files on prod host {self.host}"
            )
            return
        self.words_seen |= self.shell.static_words(root, data)
        self.nesting += 1
        self.shell.remote += 1
        try:
            with self.shell.child():
                for words, _assignments, redirects in self.shell.commands(root, data):
                    if not self.read_only(words, redirects, data):
                        self.shell.decisions.ask(
                            f"write on prod host {self.host}: {summary(words)}"
                        )
                        return
        finally:
            self.nesting -= 1
            self.shell.remote -= 1

    def writes_files(self, root, data):
        stack = [root]
        while stack:
            node = stack.pop()
            if node.type == "file_redirect":
                operator = next((c.type for c in node.children if not c.is_named), "")
                targets = [
                    self.shell.literal(c, data)
                    for c in node.named_children
                    if c.type != "file_descriptor"
                ]
                if operator in {">", ">>", "&>", "&>>", ">|", "<>", ">&"} and not all(
                    t is not None and (t.startswith("/dev/") or t.isdigit())
                    for t in targets
                ):
                    return True
            stack.extend(node.children)
        return False

    def read_only(self, words, redirects, data):
        name, args = unwrap(words)
        if name is None:
            return not words
        if (
            "/" not in name
            and len(args) == 1
            and args[0] in VERSION_FLAGS
            and name not in REMOTE_NO_SHORTCUT
            and not self.shell.rollout(name, [])
            and not words_of(name) & REMOTE_ACTION_WORDS
        ):
            # `otelcol-contrib --version`: a bare program asked only for its version or
            # help. A path-named one, a shell, a power or service tool, or a name with a
            # rollout word (deploy, release, …) may ignore its flags and keeps the check.
            return True
        base = posixpath.basename(name)
        operands = [a for a in args if a is None or not a.startswith("-")]
        sub = operands[0] if operands else None
        flags = {a for a in args if a is not None}
        if base in REMOTE_READ:
            return True
        if None in args and base in {
            "sort",
            "uniq",
            "sysctl",
            "hostname",
            "date",
            "yq",
            "dmesg",
            "awk",
            "gawk",
            "mawk",
            "nawk",
            "tree",
            "xxd",
            "bq",
        }:
            # The rules below read every argument; a run-time word could be a write flag.
            return False
        if base == "tree":
            return not any(a == "-o" or a.startswith("-o") for a in args)
        if base == "xxd":
            # A second operand is the output file.
            return len(positional(args, set("cglsoC"))) <= 1
        if base == "bq" and bq_writes(args):
            return False
        if base == "sort":
            return not any(
                a == "--output" or a.startswith("--output=") or short_has(a, "o")
                for a in args
            )
        if base == "uniq":
            return len(positional(args, set("fsw"))) <= 1
        if base == "sysctl":
            return not any(
                a in {"--write", "--load", "--system"}
                or short_has(a, "wp")
                or ("=" in a and not a.startswith("-"))
                for a in args
            )
        if base == "hostname":
            return not positional(args, set()) and not (
                {"-F", "--file", "-b", "--boot"} & flags
            )
        if base == "date":
            values = positional(args, set("rdf"), {"--date", "--reference", "--file"})
            return not any(
                a == "--set" or a.startswith("--set=") or short_has(a, "s")
                for a in args
            ) and all(v.startswith("+") for v in values)
        if base == "yq":
            return not any(a == "--inplace" or short_has(a, "i") for a in args)
        if base == "dmesg":
            return not any(
                a
                in {
                    "--clear",
                    "--read-clear",
                    "--console-off",
                    "--console-on",
                    "--console-level",
                }
                or short_has(a, "CcDEn")
                for a in args
            )
        if base in {"awk", "gawk", "mawk", "nawk"}:
            return not (
                {"-f", "--file", "-i", "--include"} & flags
                or any(AWK_WRITE.search(a) for a in args)
            )
        if base == "ssh":
            # A hop from the prod host to another host runs there; only a hop to another
            # prod host is checked again.
            host, remote, dynamic, no_session = ssh_target(args)
            if no_session:
                return True
            if not self.hops:
                return False
            prod_hosts = self.shell.targets.get("ssh_hosts", [])
            if dynamic:
                # A loop variable host resolves to the prod names written in the script.
                named = sorted(
                    w
                    for w in self.words_seen
                    if matches(w.rsplit("@", 1)[-1], prod_hosts)
                )
                if not named:
                    return True
                host = named[0]
            elif not matches(host, prod_hosts):
                return True
            if not remote or any(w is None for w in remote):
                return False
            Remote(self.shell, host).script(" ".join(remote))
            return True
        if base in SHELLS:
            code = shell_code(args)
            if isinstance(code, str):
                self.script(code)
                return True
            return False
        if base in {".", "source"}:
            return bool(args) and args[0] is not None and args[0].startswith("/etc/")
        # sed, curl, wget, openssl and kubectl have write forms hidden in option clusters
        # and scripts (sed -ri, sed 'w f', curl -fsSLo f, openssl -out, kubectl auth
        # reconcile); on a prod host they always ask instead of being parsed.
        if base == "find":
            return not (
                {
                    "-delete",
                    "-exec",
                    "-execdir",
                    "-ok",
                    "-okdir",
                    "-fprint",
                    "-fprintf",
                    "-fls",
                }
                & flags
            )
        if base in {"systemctl", "service"}:
            return sub in {
                "status",
                "show",
                "cat",
                "list-units",
                "list-unit-files",
                "list-timers",
                "list-sockets",
                "is-active",
                "is-enabled",
                "is-failed",
                "list-dependencies",
                "get-default",
                None,
            }
        if base == "journalctl":
            return not any(
                a and a.startswith(("--vacuum", "--rotate", "--flush", "--sync"))
                for a in args
            )
        if base in {"docker", "podman", "nerdctl"}:
            second = operands[1] if len(operands) > 1 else None
            return sub in {
                "ps",
                "logs",
                "inspect",
                "images",
                "stats",
                "top",
                "version",
                "info",
                "port",
                "history",
                "diff",
                "events",
            } or (
                sub
                in {
                    "network",
                    "volume",
                    "image",
                    "container",
                    "system",
                    "compose",
                    "context",
                }
                and second
                in {
                    "ls",
                    "list",
                    "inspect",
                    "logs",
                    "ps",
                    "top",
                    "port",
                    "df",
                    "info",
                    "config",
                    "images",
                    "version",
                    "history",
                    "stats",
                    None,
                }
            )
        if base == "git":
            _repo, git_sub, rest = git_parts(args, "/")
            rest_flags = {a for a in rest if a is not None}
            if git_sub in {
                "status",
                "log",
                "show",
                "diff",
                "rev-parse",
                "ls-files",
                "ls-tree",
                "describe",
                "shortlog",
                "blame",
                "cat-file",
                "reflog",
                "rev-list",
                "grep",
                "check-ignore",
                "for-each-ref",
                "merge-base",
                "name-rev",
                "show-ref",
                "count-objects",
                "ls-remote",
            }:
                return True
            positionals = [a for a in rest if a is None or not a.startswith("-")]
            if git_sub == "symbolic-ref":
                return len(positionals) <= 1 and "--delete" not in rest_flags
            if git_sub == "tag":
                return not positionals or bool(
                    {"-l", "--list", "--contains", "--points-at", "--merged"}
                    & rest_flags
                )
            if git_sub == "branch":
                return not (
                    {
                        "-d",
                        "-D",
                        "-m",
                        "-M",
                        "-c",
                        "-C",
                        "--delete",
                        "--move",
                        "--copy",
                        "-f",
                        "--force",
                        "--set-upstream-to",
                        "-u",
                    }
                    & rest_flags
                )
            if git_sub == "remote":
                return [a for a in rest if a is not None][:1] in (
                    [],
                    ["-v"],
                    ["show"],
                    ["get-url"],
                )
            if git_sub == "config":
                return bool(
                    {"--get", "--get-all", "-l", "--list", "--get-regexp"} & rest_flags
                )
            return False
        if base == "ip":
            return not (
                {
                    "add",
                    "del",
                    "delete",
                    "flush",
                    "change",
                    "replace",
                    "set",
                    "append",
                    "prepend",
                    "save",
                    "restore",
                    "exec",
                }
                & flags
            )
        if base in CLOUD_VERB_FIRST:
            return first_verb(args) is None
        if base in {"terraform", "tofu"}:
            return (
                sub
                in {
                    "plan",
                    "show",
                    "output",
                    "validate",
                    "version",
                    "providers",
                    "graph",
                    "fmt",
                }
                and "-write" not in flags
            )
        if base == "mise":
            return sub in {
                "which",
                "ls",
                "list",
                "current",
                "where",
                "doctor",
                "version",
                "env",
                "tasks",
                "config",
                "outdated",
                None,
            }
        if base == "patronictl":
            positional_words = [
                a for a in args if a is not None and not a.startswith("-")
            ]
            # -c takes the config path, which is the first positional word seen here.
            verbs = [w for w in positional_words if not w.startswith("/")]
            return verbs[:1] in (
                ["list"],
                ["history"],
                ["show-config"],
                ["topology"],
                ["version"],
                [],
            )
        if base in {"crontab"}:
            return flags == {"-l"}
        if base in {"dpkg", "rpm"}:
            return bool({"-l", "-s", "-L", "-q", "-qa", "--list", "--status"} & flags)
        if base in {"apt", "apt-cache"}:
            return sub in {"list", "show", "search", "policy", "depends", "rdepends"}
        if base in {
            "timedatectl",
            "hostnamectl",
            "localectl",
            "loginctl",
            "networkctl",
            "resolvectl",
        }:
            return sub in {"status", "show", "list", "list-sessions", None}
        if base in {"env", "printenv"}:
            return False
        return False


# Flags that make a program print its version or usage and exit. -V is left out: it is
# verbose or verify for many tools, and sh/dash/zsh -V still run the script on stdin.
VERSION_FLAGS = {"--help", "--version"}
# A bare program that may act whatever its flags say (power state, a shell).
REMOTE_NO_SHORTCUT = SHELLS | {
    "reboot",
    "shutdown",
    "halt",
    "poweroff",
    "init",
    "telinit",
    "systemctl",
    "service",
}
SUBCOMMAND_WORD = re.compile(r"[a-z][a-z0-9-]*")


def help_only(args):
    """`sops decrypt --help`: --help plus bare words, nothing else. --version and -V do
    not count: `sops decrypt FILE --version` still reads FILE. A run-time word, another
    flag or an operand with a dot or slash does not count either."""
    if not args or any(a is None for a in args):
        return False
    return "--help" in args and all(
        a == "--help" or SUBCOMMAND_WORD.fullmatch(a) for a in args
    )


IMP_PERMIT = re.compile(r"imp[-_]permit(?![-_]gate)", re.IGNORECASE)
IMP_PERMIT_NAMES = ("imp-permit", "imp_permit", "imp-permits", "imp_permit.py")
# {a,b} and {a..z} groups that Bash brace expansion rewrites (not ${var} or find's {}).
BRACE = re.compile(r"(?<!\$)\{([^{}]*)\}")
BRACE_RANGE = re.compile(r"(\w)\.\.(\w)")
BRACKET = re.compile(r"\[!?\]?[^\]]*\]")
# A glob needs this many literal characters (not counting a .py suffix) before it counts
# as naming imp-permit, so `*`, `*.py`, `*s`, `i*` or `[a-z]*` (which also match every
# ordinary name) stay silent.
GLOB_LITERALS = 3


def expand_braces(word, limit=64):
    """The words Bash brace expansion makes of word; a {x..y} range becomes [x-y]."""
    done, todo = [], [word]
    while todo and len(done) + len(todo) <= limit:
        current = todo.pop()
        group = next(
            (
                m
                for m in BRACE.finditer(current)
                if "," in m.group(1) or BRACE_RANGE.fullmatch(m.group(1))
            ),
            None,
        )
        if group is None:
            done.append(current)
            continue
        span = BRACE_RANGE.fullmatch(group.group(1))
        choices = (
            ["[{}-{}]".format(*sorted(span.groups()))]
            if span
            else group.group(1).split(",")
        )
        todo += [current[: group.start()] + c + current[group.end() :] for c in choices]
    return done + todo


def imp_permit_glob(name):
    """A glob that may expand to imp-permit, imp_permit(.py) or imp-permits."""
    # The .py suffix is not part of the name: `*.py` is not about imp_permit.py.
    literals = re.sub(r"[*?]", "", BRACKET.sub("", name.removesuffix(".py")))
    return (
        any(c in name for c in "*?[")
        and len(literals) >= GLOB_LITERALS
        and any(fnmatch.fnmatchcase(n, name) for n in IMP_PERMIT_NAMES)
    )


def imp_permit_literal(text):
    """imp-permit, imp_permit.py or imp-permits/ (not imp-permit-gate), also after brace
    expansion (`imp{-,_}permit`). A backslash-newline inside a word is a line
    continuation the shell removes (`imp_per\\<newline>mit.py`)."""
    text = text.replace("\\\n", "")
    if IMP_PERMIT.search(text):
        return True
    return any(
        IMP_PERMIT.search(expanded)
        for word in text.split()
        for expanded in expand_braces(word.strip("'\"();|&`"))
    )


def imp_permit_globbed(text):
    """A word that, after brace expansion, is a glob that may expand to imp-permit
    (`imp-p????t`, `i*-p*t`, find -name 'imp-p*')."""
    return any(
        imp_permit_glob(posixpath.basename(expanded.rstrip("/")).lower())
        for word in text.split()
        for expanded in expand_braces(word.strip("'\"();|&`"))
    )


# Tools that only read or list what an imp-permit glob names: in their argument
# positions the glob passes (glob_readonly_arguments). bat (--pager), less/more (LESSOPEN)
# and every tool not listed keep the strict check.
READ_TOOLS = {
    "ls",
    "tree",
    "stat",
    "file",
    "du",
    "wc",
    "cat",
    "head",
    "tail",
    "grep",
    "egrep",
    "fgrep",
    "rg",
    "fd",
    "fdfind",
    "find",
}
# Later pipeline stages that only filter text, so a listing piped into them runs nothing.
FILTER_TOOLS = {"sort", "uniq", "cut", "tr", "column", "nl"}


def filter_writes(base, args):
    """sort -o FILE and uniq IN OUT write a file themselves, so they keep what they read."""
    if any(a is None for a in args):
        return True
    if base == "sort":
        # GNU getopt takes any unambiguous prefix of --output (--out=f, --o f).
        return any(
            a.startswith("--o")
            or (a.startswith("-") and not a.startswith("--") and "o" in a[1:])
            for a in args
        )
    if base == "uniq":
        return len([a for a in args if a == "-" or not a.startswith("-")]) > 1
    return False


def has_substitution(node):
    """Whether $(…), `…` or <(…) appears anywhere under node."""
    stack = [node]
    while stack:
        current = stack.pop()
        if current.type in {"command_substitution", "process_substitution"}:
            return True
        stack.extend(current.children)
    return False


# Builtins that rebind a command name, a variable or the shell's own output, or run code
# that may (eval 'cat() …', trap '…' DEBUG, source a file, command exec, zsh noglob exec).
# `command <read tool>` and `command -v|-V` are exempt (see Shell.command_reads).
# set and shopt stay out: `set -euo pipefail` rebinds nothing.
REBINDING_BUILTINS = {
    "exec",
    "alias",
    "unalias",
    "hash",
    "enable",
    "builtin",
    "export",
    "declare",
    "typeset",
    "local",
    "readonly",
    "unset",
    "eval",
    "trap",
    "source",
    ".",
    "command",
    "noglob",
}
# Variables that change which program a name runs, what a shell or rg loads first, or
# how words split (zsh path/fpath arrays too). Other assignments (`n=3`, `D=…`) rebind
# nothing; their values are checked as words anyway.
REBINDING_VARIABLES = re.compile(
    r"(?i)(path|fpath|cdpath|bash_env|env|ripgrep_config_path|ifs|ps4|prompt_command"
    r"|bash_func_.*|ld_.*|dyld_.*"
    # zsh special hashes and bash 4 tables that rebind a command name:
    # commands[cat]=/usr/bin/python3, functions[cat]='python3 "$@"'.
    r"|commands|functions|aliases|galiases|saliases|dis_.*|bash_cmds|bash_aliases)"
)
# `set` and `shopt` forms that rebind nothing. Anything else (set -k moves name=value
# words into the environment, set -H turns on history expansion) counts as rebinding.
SET_SAFE_OPTIONS = {"errexit", "nounset", "pipefail", "xtrace", "verbose", "noclobber"}
SET_SAFE_CLUSTER = re.compile(r"[-+][euxvC]+")
SHOPT_SAFE_OPTIONS = {
    "nullglob",
    "failglob",
    "globstar",
    "dotglob",
    "nocaseglob",
    "extglob",
}


def safe_set(base, args):
    """`set -euo pipefail`, `set +x`, `shopt -s nullglob`: rebinds nothing."""
    if any(a is None for a in args):
        return False
    if base == "set":
        expect_option = False
        for a in args:
            if expect_option:
                if a not in SET_SAFE_OPTIONS:
                    return False
                expect_option = False
            elif a in {"-o", "+o"}:
                expect_option = True
            elif SET_SAFE_CLUSTER.fullmatch(a.replace("o", "")) and a.endswith("o"):
                # -euo pipefail: a cluster ending in o takes the next word.
                expect_option = True
            elif not SET_SAFE_CLUSTER.fullmatch(a):
                return False
        return not expect_option
    if base == "shopt":
        return (
            bool(args)
            and args[0] in {"-s", "-u"}
            and all(a in SHOPT_SAFE_OPTIONS for a in args[1:])
        )
    return False
# ${f:=x}, ${f=x} and ${a[0]:=x} assign while expanding.
ASSIGNING_EXPANSION = re.compile(r"^\$\{[#!]?\w+(\[[^\]]*\])?:?=")
# $_ (the previous command's last argument) in any expansion form: ${_}, ${_:-x}, ${_%.py}.
LAST_ARGUMENT_EXPANSION = re.compile(r"^\$\{[#!]?_(?![A-Za-z0-9_])")
# A backslash-newline between two non-blank characters: a line continuation inside a word.
MID_WORD_CONTINUATION = re.compile(rb"\S\\\n\S")
# Names on a prod host that may act whatever their flags say.
REMOTE_ACTION_WORDS = {
    "restart",
    "reload",
    "start",
    "stop",
    "kill",
    "cleanup",
    "clean",
    "purge",
    "backup",
    "restore",
    "migrate",
    "drop",
    "delete",
    "remove",
    "reset",
    "wipe",
    "flush",
}

FD_EXEC_CLUSTER = re.compile(r"-[A-Za-z]*[xX]")

# READ_TOOLS with options that run a program or write a file (runs_program).
EXEC_OPTION_TOOLS = {"find", "fd", "fdfind", "rg", "tree"}


def runs_program(base, args):
    """find -exec/-execdir/-ok/-okdir and the writing or deleting actions, fd
    -x/-X/--exec(-batch) (also -x=CMD), rg --pre, tree -o FILE."""
    if base == "find":
        return any(
            a
            in {
                "-exec",
                "-execdir",
                "-ok",
                "-okdir",
                "-delete",
                "-fprint",
                "-fprint0",
                "-fprintf",
                "-fls",
            }
            for a in args
        )
    if base in {"fd", "fdfind"}:
        # -x/-X in a short cluster, with the command attached or not (-xmd5, -x=CMD,
        # -Hx); a value attached to another option may trip it, which only asks.
        return any(
            a.startswith("--exec") or FD_EXEC_CLUSTER.match(a) is not None for a in args
        )
    if base == "rg":
        return any(
            a == "--pre"
            or a.startswith("--pre=")
            or a.startswith("--hostname-bin")
            for a in args
        )
    if base == "tree":
        return any(short_cluster(a, "o") or a.startswith("--output") for a in args)
    return False


def short_cluster(word, letter):
    return (
        word is not None
        and word.startswith("-")
        and not word.startswith("--")
        and len(word) > 1
        and letter in word[1:]
        and word[1:].isalpha()
    )


def heredoc_bodies(node):
    """(start, end) byte ranges of the heredoc bodies under a node."""
    found, stack = [], [node]
    while stack:
        current = stack.pop()
        if current.type == "heredoc_body":
            found.append((current.start_byte, current.end_byte))
        else:
            stack.extend(current.children)
    return tuple(found)


class Words(list):
    """A command's static words (None where only known at run time), with tails[i] the
    spelled-out last path component of a run-time word (`$O/HEAD` -> HEAD), else None."""

    # Where the command sits in the text that was parsed, for the cloud permit's own lexer:
    # `source` runs from the command's first byte to the end of that text, `span` is the
    # command node (through the end of an enclosing redirected_statement). None when the
    # words did not come from a parse.
    _data = None
    _start = _end = 0
    _gaps = ()

    @property
    def source(self):
        if self._data is None:
            return None
        return self._data[self._start :].decode("utf-8", "replace")

    @property
    def span(self):
        """The command node's text without the bodies of heredocs (data, not command)."""
        if self._data is None:
            return None
        pieces, position = [], self._start
        for start, end in sorted(self._gaps):
            if self._start <= start and end <= self._end:
                pieces.append(self._data[position:start])
                position = end
        pieces.append(self._data[position : self._end])
        return b"".join(pieces).decode("utf-8", "replace")

    def __init__(self):
        super().__init__()
        self.tails = []
        # The text of each run-time word, None for a static one.
        self.texts = []
        # The command they were read from.
        self.node = None

    def held(self, start):
        """The words from start on as arguments: each with its text, for one known only at run time."""
        return tuple(zip(self[start:], self.texts[start:]))

    def filled(self, index, values):
        """A copy with the word at index replaced by the given words and their texts. A run-time word
        keeps what its text starts with (`--project=`), and no `$` that would be filled in again."""
        copy = Words()
        texts = [text if word is None else None for word, text in values]
        copy.extend([*self[:index], *(word for word, _ in values), *self[index + 1 :]])
        tails = [text and static_tail(text) for text in texts]
        copy.tails = [*self.tails[:index], *tails, *self.tails[index + 1 :]]
        starts = [text and type(text)(re.split(r"[$`]", text)[0]) for text in texts]
        copy.texts = [*self.texts[:index], *starts, *self.texts[index + 1 :]]
        copy.node = self.node
        return copy

    def with_arguments(self, known):
        """The words with the arguments of a function filled in, itself when none of them takes any."""
        filled = self
        for index in range(len(self) - 1, -1, -1):
            found = self.texts[index] and ARGUMENT_WORD.fullmatch(self.texts[index])
            if not found:
                continue
            every = found["every"] or found["rest"]
            if every:
                taken = known[max(int(found["start"] or 1) - 1, 0) :]
                if every == "*" and found["quote"]:
                    words = [word for word, _ in taken]
                    taken = ((None if None in words else " ".join(words), None),)
            else:
                at = int(found["one"] or found["long"]) - 1
                taken = known[at : at + 1]
            if found["option"]:
                if len(taken) != 1 or taken[0][0] is None:
                    continue
                taken = ((found["option"] + taken[0][0], None),)
            elif not found["quote"]:
                # Bash splits the value of an unquoted one into words.
                taken = [
                    pair
                    for word, text in taken
                    for pair in ([(None, text)] if word is None else [(w, None) for w in word.split()])
                ]
            filled = filled.filled(index, taken)
        return filled


# A word that is one variable (`$TF`, `"${TF}"`, `"${cmd[@]}"`) or takes the arguments of a function
# or script (`"$@"`, `"${@:2}"`, `$1`, `--sql="$1"`).
VARIABLE_WORD = re.compile(r"(\"?)\$(?:([A-Za-z_]\w*)|\{([A-Za-z_]\w*)(\[[@*]\])?\})\1")
SPELLED_KEY = re.compile(r"\"?([A-Za-z][\w.-]*=)")
ARGUMENT_USE = re.compile(rb"\$\{?[@*1-9]")
ARGUMENT_WORD = re.compile(
    r"(?P<option>--[\w-]+=)?(?P<quote>\"?)\$(?:(?P<every>[@*])|(?P<one>[1-9])"
    r"|\{(?:(?P<rest>[@*])(?::(?P<start>\d+))?|(?P<long>\d+))\})(?P=quote)"
)
# What runs a function where its calls are not read: exported to another shell or printed into its
# code, behind `coproc`, or in an alias.
HANDS_OUT_FUNCTIONS = re.compile(
    r"\b(?:export|declare|typeset)\s+(?:-\w+\s+)*-\w*f|\ballexport\b|\bset\s+(?:-\w+\s+)*-\w*a"
    r"|\b(?:coproc|alias)\s"
)


class Loose(str):
    """The text of a run-time word that may be no argument or several (`$X`, `"${a[@]}"`)."""

    __slots__ = ()


def one_word(node):
    """Whether the shell makes exactly one argument of a word, whatever its expansions hold."""
    if node.type == "string":
        return not any("expansion" in c.type and b"@" in c.text for c in node.children)
    if node.type == "concatenation":
        return all(map(one_word, node.named_children))
    return node.type in {"word", "raw_string", "ansi_c_string", "number", "arithmetic_expansion"}


def word_texts(words, args):
    """How each run-time word among the arguments is written, None where not known. unwrap returns a
    suffix of the words, so the texts are the same suffix."""
    texts = getattr(words, "texts", [])
    return texts[len(words) - len(args) :] if len(texts) == len(words) else [None] * len(args)


# A run-time word ending in /NAME with NAME spelled out, optionally closing a "…" string.
STATIC_TAIL = re.compile(r"(?s).*[^/\s]/([A-Za-z0-9._@+-]+)\"?")


def static_tail(text):
    """NAME when text is `<anything>/NAME`; None when the last component is dynamic."""
    match = STATIC_TAIL.fullmatch(text)
    return match.group(1) if match and match.group(1) not in {".", ".."} else None


NOT_EPHEMERAL = object()
# Arguments that make an installer or runner print its version or usage and exit.
INFO_FLAGS = {"--version", "-V", "--help", "-h"}
# go run flags that take a value, so the word after them is not the package.
GO_VALUE_FLAGS = {
    "-C",
    "-tags",
    "-ldflags",
    "-gcflags",
    "-asmflags",
    "-gccgoflags",
    "-p",
    "-mod",
    "-modfile",
    "-overlay",
    "-pkgdir",
    "-installsuffix",
    "-compiler",
    "-buildmode",
    "-covermode",
    "-coverpkg",
    "-pgo",
}
# go run flags that hand the built binary to another program.
GO_EXEC_FLAGS = {"-exec", "-toolexec"}
EXACT_VERSION = re.compile(
    r"v\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?|[0-9a-f]{40}"
)


def go_run_launch(args):
    """What `go run PKG@VERSION args` launches, like runner_launch: [binary, *args] when
    PKG carries an exact version (a semver tag or a full 40-hex commit), NOT_EPHEMERAL for
    @latest, a branch, no version or a package that is not the first operand, None when
    -exec/-toolexec hands the binary to another program or the package is a run-time
    word."""
    index = 0
    while index < len(args):
        arg = args[index]
        if arg is None:
            return None
        if arg.split("=", 1)[0].lstrip("-") in {f.lstrip("-") for f in GO_EXEC_FLAGS}:
            return None
        if arg.startswith("-"):
            index += 2 if "-" + arg.lstrip("-") in GO_VALUE_FLAGS else 1
            continue
        package, _, version = arg.partition("@")
        if not EXACT_VERSION.fullmatch(version) or not package:
            return NOT_EPHEMERAL
        parts = [p for p in package.split("/") if p]
        # example.com/x/tool/v2 builds tool: a trailing major-version element is no name.
        if len(parts) > 1 and re.fullmatch(r"v\d+", parts[-1]):
            parts.pop()
        return [parts[-1], *args[index + 1 :]]
    return NOT_EPHEMERAL


# Runner options that take a value, so the word after them is not the package.
RUNNER_VALUE_OPTIONS = {
    "-p",
    "--package",
    "--from",
    "--with",
    "--with-requirements",
    "--with-editable",
    "-w",
    "--python",
    "--registry",
    "--cache",
    "--prefix",
    # uv/uvx index and environment options.
    "--index",
    "--index-url",
    "--extra-index-url",
    "--default-index",
    "--find-links",
    "--env-file",
    "--directory",
    "--project",
    "--extra",
    "--group",
}
# Runner options that run a shell string instead of a package binary.
RUNNER_CODE_OPTIONS = {"-c", "--call", "--shell-mode"}
# nix options that take one value, and the ones that take two (--option NAME VALUE).
NIX_VALUE_OPTIONS = {
    "--inputs-from",
    "-I",
    "--include",
    "--profile",
    "--system",
    "--store",
    "--eval-store",
    "-f",
    "--file",
    "--expr",
    "--reference-lock-file",
    "--output-lock-file",
    "--log-format",
    "-j",
    "--max-jobs",
    "--cores",
    "--extra-experimental-features",
    "--experimental-features",
    "-k",
    "--keep",
    "-u",
    "--unset",
    "--substituters",
    "--extra-substituters",
    "--builders",
    "--trusted-public-keys",
    "--extra-trusted-public-keys",
}
NIX_TWO_VALUE_OPTIONS = {
    "--override-input",
    "--option",
    "--arg",
    "--argstr",
    "--override-flake",
    "-s",
    "--set-env-var",
}
# Packages whose main program is named otherwise (nix run nixpkgs#awscli2 runs aws).
NIX_MAIN_PROGRAMS = {
    "awscli": "aws",
    "awscli2": "aws",
    "google-cloud-sdk": "gcloud",
    "opentofu": "tofu",
    "openssh": "ssh",
    "azure-cli": "az",
    "kubernetes-helm": "helm",
    "nodejs": "node",
    "ripgrep": "rg",
    "postgresql": "psql",
    "mysql": "mysql",
    "redis": "redis-cli",
    "github-cli": "gh",
    "gitFull": "git",
    "doctl": "doctl",
    "flyctl": "fly",
    "hcloud": "hcloud",
    "oci-cli": "oci",
}
# uv run options that fetch packages for this one run.
UV_RUN_FETCH_OPTIONS = {"--with", "-w", "--with-requirements", "--with-editable"}
# Global options that take a value before a tool's subcommand (`pnpm --filter web add`).
GLOBAL_VALUE_OPTIONS = {
    "npm": {"--prefix", "-w", "--workspace", "-C", "--userconfig", "--cache", "--registry"},
    "pnpm": {"--filter", "-F", "--dir", "-C", "--workspace-dir", "--config-dir"},
    "yarn": {"--cwd"},
    "bun": {"--cwd", "--config"},
    "aube": {"--cwd"},
    "uv": {"--directory", "--project", "--config-file", "--cache-dir"},
    "nix": NIX_VALUE_OPTIONS | NIX_TWO_VALUE_OPTIONS,
    "mise": {"-C", "--cd", "-E", "--env", "-j", "--jobs"},
    "go": {"-C"},
    "cargo": {"--config", "-Z", "--color"},
}


def subcommand_index(base, args):
    """Index of a tool's subcommand: global options and their values skipped
    (`pnpm --filter web add x` → add, `nix --option a b run …` → run)."""
    values = GLOBAL_VALUE_OPTIONS.get(base, set())
    index = 0
    while index < len(args):
        arg = args[index]
        if arg is None or not arg.startswith("-"):
            return index
        if arg in values:
            index += 3 if arg in NIX_TWO_VALUE_OPTIONS else 2
            continue
        index += 1
    return index


def leading_options(args):
    """A runner's own options: the words before its first operand or `--`, values of
    RUNNER_VALUE_OPTIONS skipped (`uv run --with x pytest -w 4` gives --with only)."""
    found, index = [], 0
    while index < len(args):
        arg = args[index]
        if arg is None or arg == "--" or not arg.startswith("-"):
            break
        found.append(arg)
        index += 2 if arg in RUNNER_VALUE_OPTIONS else 1
    return found


def mise_command_option(args):
    """The -c/--command string of mise exec: the string, None when it is a run-time
    word, False when there is none."""
    for index, arg in enumerate(args):
        if arg is None:
            continue
        if arg in {"-c", "--command"}:
            return args[index + 1] if index + 1 < len(args) else None
        if arg.startswith("--command="):
            return arg.partition("=")[2]
    return False


def running_under_claude():
    """Runner rule: KURA_AGENT names the agent, else no GROK_PLUGIN_ROOT/PLUGIN_ROOT."""
    named = os.environ.get("KURA_AGENT", "").strip().lower()
    if named:
        return named == "claude"
    return not os.environ.get("GROK_PLUGIN_ROOT") and not os.environ.get("PLUGIN_ROOT")


def sandboxed_claude(tool_input, cwd=None):
    """True when Claude Code runs this Bash call inside its own sandbox: the hook runs
    under Claude Code (runner rule: KURA_AGENT, else no GROK_PLUGIN_ROOT/PLUGIN_ROOT) and
    the call leaves dangerouslyDisableSandbox unset or false. Codex, Grok Build and pi
    payloads carry no such flag, so their calls count as unsandboxed. The flag only
    matters while the sandbox is on: when no settings file turns it on the flag changes
    nothing and is ignored (see sandbox_switched_off)."""
    if not running_under_claude() or not isinstance(tool_input, dict):
        return False
    # Identity, not equality: 0 == False, but `"dangerouslyDisableSandbox": 0` is not the
    # boolean Claude Code sends, so it counts as unsandboxed.
    flag = tool_input.get("dangerouslyDisableSandbox")
    return flag is None or flag is False or sandbox_switched_off(cwd)


def managed_settings_files():
    """The managed settings files of this platform: managed-settings.json, then the
    managed-settings.d/*.json drop-ins in name order. AGENT_GUARD_MANAGED_DIR replaces the
    directory (the hook's own environment, which the agent does not control; the tests
    use it to stay off the real machine)."""
    folder = os.environ.get("AGENT_GUARD_MANAGED_DIR")
    if not folder:
        if sys.platform == "darwin":
            folder = "/Library/Application Support/ClaudeCode"
        elif sys.platform.startswith("linux"):
            folder = "/etc/claude-code"
        else:
            return []
    files = [os.path.join(folder, "managed-settings.json")]
    try:
        names = sorted(os.listdir(os.path.join(folder, "managed-settings.d")))
    except FileNotFoundError:
        names = []
    files += [
        os.path.join(folder, "managed-settings.d", n) for n in names if n.endswith(".json")
    ]
    return files


def project_directories(cwd):
    """Where project settings are looked up: $CLAUDE_PROJECT_DIR and the payload cwd,
    each with its ancestors up to and including the first that holds a `.git` entry (none
    found: the start directory alone), both as given and as real paths, and the main
    checkout a `.git` file (a worktree) points to. None when a `.git` file cannot be read or does
    not tell where that checkout is."""
    found = []

    def add(path):
        if path not in found:
            found.append(path)

    for start in (os.environ.get("CLAUDE_PROJECT_DIR"), cwd):
        if not start:
            continue
        for first in dict.fromkeys((os.path.abspath(start), os.path.realpath(start))):
            walked, current, root = [], first, None
            while True:
                walked.append(current)
                if os.path.lexists(os.path.join(current, ".git")):
                    root = current
                    break
                parent = os.path.dirname(current)
                if parent == current:
                    break
                current = parent
            for path in walked if root else [first]:
                add(path)
            if root is None:
                continue
            gitfile = os.path.join(root, ".git")
            if not os.path.isfile(gitfile):
                continue
            try:
                with open(gitfile, encoding="utf-8") as handle:
                    pointer = handle.read().strip()
            except (OSError, ValueError):
                return None
            if not pointer.startswith("gitdir:"):
                return None
            target = os.path.normpath(
                os.path.join(os.path.dirname(gitfile), pointer.partition(":")[2].strip())
            )
            # <main>/.git/worktrees/<name>: the main checkout is what the target hangs off. With
            # `git init --separate-git-dir` the pointer does not tell where it is.
            match = re.fullmatch(r"(.*)/worktrees/[^/]+", target)
            if match and posixpath.basename(match.group(1)) != ".git":
                return None
            if match:
                add(posixpath.dirname(match.group(1)))
    return found


def sandbox_switched_off(cwd=None):
    """True only when no settings file turns the sandbox on. Read: settings.json in the
    config dir ($CLAUDE_CONFIG_DIR, else ~/.claude), which must exist; the managed files
    (managed_settings_files); and .claude/settings.json plus .claude/settings.local.json
    in every project directory (project_directories). /sandbox writes sandbox.enabled
    into the project's local file. A file that says sandbox.enabled is true, or exists
    but cannot be read or parsed, leaves the sandbox on, and so does an unreadable
    worktree pointer. Not visible: --settings, MDM and server-managed settings."""
    folder = os.environ.get("CLAUDE_CONFIG_DIR") or os.path.join(
        os.path.expanduser("~"), ".claude"
    )
    projects = project_directories(cwd)
    if projects is None:
        return False
    files = [(os.path.join(folder, "settings.json"), True)]
    try:
        files += [(path, False) for path in managed_settings_files()]
    except OSError:
        return False
    for directory in projects:
        for name in ("settings.json", "settings.local.json"):
            files.append((os.path.join(directory, ".claude", name), False))
    for path, required in files:
        try:
            with open(path, encoding="utf-8") as handle:
                settings = json.load(handle)
        except FileNotFoundError:
            if required or os.path.islink(path):
                return False
            continue
        except (OSError, ValueError):
            return False
        if not isinstance(settings, dict):
            return False
        sandbox = settings.get("sandbox")
        if isinstance(sandbox, dict) and sandbox.get("enabled") is True:
            return False
    return True


def args_after(args, word):
    """The arguments after the first occurrence of word (a subcommand)."""
    for index, value in enumerate(args):
        if value == word:
            return args[index + 1 :]
    return []


class Alternatives(list):
    """Several readings of what a runner launches; each one is checked."""


def runner_code_option(arg):
    """Whether a runner option runs a shell string: -c, --call, --shell-mode, an
    unambiguous abbreviation of the long ones (npm takes --cal), or a short cluster
    holding c (`npx -yc 'cmd'`)."""
    name = arg.split("=", 1)[0]
    if name in RUNNER_CODE_OPTIONS:
        return True
    if name.startswith("--") and len(name) > 3:
        return any(long.startswith(name) for long in ("--call", "--shell-mode"))
    return (
        name.startswith("-")
        and not name.startswith("--")
        and name[1:].isalpha()
        and "c" in name[1:]
    )


def runner_package_name(package):
    """The binary a package spec runs: scope and @version dropped
    (`@scope/terraform@1` → terraform)."""
    name = package
    if name.startswith("@") and "/" in name:
        name = name.split("/", 1)[1]
    name = name.split("@", 1)[0] if "@" in name[1:] else name
    return posixpath.basename(name) or package


def runner_launch(args, named=False):
    """The words an npx-style runner launches: the package's binary (scope and @version
    dropped) and its arguments, or the words after `--`. With --package/--from naming
    the package (or named=True, as for `uv run --with x cmd`), the first operand is
    already the binary. None when that cannot be told: a run-time word, a shell string
    (-c, --call or an abbreviation, a cluster holding c), or no package at all. An
    unknown option that takes a value would shift the package by one; out of scope,
    like other deliberate evasion."""
    index, named_package = 0, named
    while index < len(args):
        arg = args[index]
        if arg is None:
            return None
        if arg == "--":
            rest = args[index + 1 :]
            if not rest or rest[0] is None:
                return None
            # npx -- terraform@1 destroy runs terraform, as without the --.
            return rest if named_package else [runner_package_name(rest[0]), *rest[1:]]
        if runner_code_option(arg):
            return None
        if arg in RUNNER_VALUE_OPTIONS:
            named_package |= arg in {"-p", "--package", "--from"}
            index += 2
            continue
        if arg.startswith("-"):
            named_package |= arg.startswith(("--package=", "--from="))
            index += 1
            continue
        break
    if index >= len(args):
        return None
    package, rest = args[index], args[index + 1 :]
    if named_package:
        # npx -p pkg bin args: the first operand is already the binary.
        return [package, *rest]
    return [runner_package_name(package), *rest]


def nix_launch(sub, args):
    """The words nix shell -c/--command or nix run launches; [] for an interactive
    `nix shell` with no command; None when a run-time word hides it or nix run's program
    cannot be named. nix run's first operand is the installable and every word after it
    (with or without `--`) is the program's argument; the program is the attribute's
    main program (nixpkgs#ffmpeg runs ffmpeg, nixpkgs#awscli2 runs aws)."""
    index, installables = 0, []
    while index < len(args):
        arg = args[index]
        if arg is None:
            return None
        if sub == "shell" and arg in {"-c", "--command"}:
            rest = args[index + 1 :]
            return rest if rest and rest[0] is not None else None
        if arg == "--":
            if sub == "shell":
                return None
            program = nix_program(installables[0]) if installables else None
            return None if program is None else [program, *args[index + 1 :]]
        if arg in NIX_TWO_VALUE_OPTIONS:
            index += 3
            continue
        if arg in NIX_VALUE_OPTIONS:
            index += 2
            continue
        if arg.startswith("-"):
            index += 1
            continue
        installables.append(arg)
        index += 1
        if sub == "run":
            # After the installable, plain words and everything after `--` are the
            # program's; options before `--` (and their values) are still nix's.
            program = nix_program(arg)
            if program is None:
                return None
            plain, after, dashed = [], [], False
            while index < len(args):
                word = args[index]
                if word == "--":
                    after = args[index + 1 :]
                    dashed = True
                    break
                if word is not None and word in NIX_TWO_VALUE_OPTIONS:
                    index += 3
                    continue
                if word is not None and word in NIX_VALUE_OPTIONS:
                    index += 2
                    continue
                if word is not None and word.startswith("-"):
                    index += 1
                    continue
                plain.append(word)
                index += 1
            if dashed and plain:
                # An option missing from the tables leaves its value among the plain
                # words (`--keep AWS_PROFILE -- apply`): check both readings.
                return Alternatives([[program, *plain, *after], [program, *after]])
            return [program, *plain, *after]
    if sub == "shell":
        return []
    return None


def nix_program(installable):
    """The main program of a flake installable, or None when it cannot be named: a
    flake reference without an attribute (`github:o/r`, `.`) runs its default app."""
    if "#" not in installable:
        return None
    attr = installable.rsplit("#", 1)[-1]
    name = attr.rsplit(".", 1)[-1]
    if not name:
        return None
    return NIX_MAIN_PROGRAMS.get(name, name)


def unwrap(words):
    """The executable and its arguments after known prefixes such as env or sudo."""
    index = 0
    while index < len(words):
        value = words[index]
        if value is None:
            return None, []
        base = posixpath.basename(value)
        index += 1
        if base not in WRAPPERS:
            return value, words[index:]
        if base == "command" and words[index : index + 1] in (["-v"], ["-V"]):
            # command -v/-V only looks a name up; it runs nothing.
            return None, []
        skip_positional = POSITIONAL_PREFIX.get(base, 0)
        operands = WRAPPER_OPERANDS.get(base, set())
        while index < len(words):
            item = words[index]
            if item is None:
                return None, []
            if item == "--":
                index += 1
                break
            if item in operands or (
                # A short-option cluster such as sudo -iu USER ends in a value option.
                not item.startswith("--")
                and len(item) > 2
                and item.startswith("-")
                and f"-{item[-1]}" in operands
            ):
                index += 2
            elif item.startswith("-") or base == "env" and "=" in item:
                index += 1
            elif skip_positional:
                skip_positional -= 1
                index += 1
            else:
                break
    return None, []


def shell_operand(args):
    """(index of a shell call's first operand, its option letters). Options are skipped with
    their values (-o pipefail, -euo pipefail, --rcfile f); a run-time word ends them."""
    index, letters = 0, ""
    while index < len(args) and args[index] is not None:
        arg = args[index]
        if arg in {"--", "-"}:
            index += 1
            break
        if arg.startswith("--"):
            index += 2 if arg in {"--rcfile", "--init-file", "--emulate"} else 1
        elif arg[:1] in {"-", "+"} and len(arg) > 1:
            letters += arg[1:]
            index += 2 if arg[-1] in {"o", "O"} else 1
        else:
            break
    return index, letters


def shell_code(args):
    """The -c script of a shell call: its text, DYNAMIC, or None without -c."""
    index, letters = shell_operand(args)
    if "c" not in letters or index >= len(args):
        return None
    return DYNAMIC if args[index] is None else args[index]


def script_on_stdin(args, tails):
    """Whether a shell without -c takes its script from stdin: -s, no operand, or one that
    is stdin or a run-time word without a spelled-out name (`$OPTS`, not `$D/run.sh`). With
    a script file, stdin is that script's data."""
    index, letters = shell_operand(args)
    if "s" in letters or index >= len(args):
        return True
    if args[index] is None:
        return tails[index] is None
    return args[index] == "/dev/stdin" or args[index].startswith(("/dev/fd/", "/proc/self/fd/"))


def reads_stdin_script(command):
    try:
        parts = shlex.split(command)
    except ValueError:
        return False
    name, args = unwrap(parts)
    if name is None or posixpath.basename(name) not in SHELLS:
        return False
    return (
        not args
        or "-s" in args
        or all(a.startswith("-") and "c" not in a for a in args)
    )


def git_parts(args, cwd):
    """(repository directory or None, subcommand, remaining words) of git arguments."""
    index, repo = 0, cwd
    while index < len(args):
        value = args[index]
        if value is None:
            return None, None, []
        if not value.startswith("-"):
            break
        if value == "-C":
            target = args[index + 1] if index + 1 < len(args) else None
            if target is None or repo is None:
                repo = None
            else:
                repo = posixpath.normpath(posixpath.join(repo, expand_home(target)))
            index += 2
            continue
        if value.split("=", 1)[0] in {"--git-dir", "--work-tree"}:
            # The repository is named separately from the directory; not tracked.
            repo = None
        index += 2 if value in {"-c", "--git-dir", "--work-tree", "--namespace"} else 1
    if index >= len(args) or args[index] is None:
        return repo, None, []
    return repo, args[index], args[index + 1 :]


def git_letters(rest, values):
    """The option letters among git arguments, up to `--`. What follows a letter that takes a
    value is that value (`-Cfeature/x`, `-fBfix-12`)."""
    letters = set()
    for word in rest[: rest.index("--") if "--" in rest else None]:
        if word is not None and re.match(r"-[A-Za-z]", word):
            for letter in word[1:]:
                letters.add(letter)
                if letter in values:
                    break
    return letters


def git_discard(sub, rest, flags):
    # Any operand may be a path (git checkout src/foo.py discards its changes); with a
    # branch operand the snapshot is only an unused ref. Creating a branch keeps the
    # working tree.
    if sub in {"checkout", "restore"} and (
        {"--ours", "--theirs", "-m", "--merge"} & flags
        or any(a.startswith("--conflict") for a in flags)
    ):
        # Picking a side of a conflict is resolution, and git stash create cannot run
        # while paths are unmerged.
        return None
    if sub == "checkout":
        letters = git_letters(rest, "bB")
        if "--force" in flags or "f" in letters:
            # -f throws local changes away, also when it creates (-b) or resets (-B) a branch.
            return "checkout -f -B" if "B" in letters else "checkout"
        if "--detach" in rest[: rest.index("--") if "--" in rest else None] or "d" in letters:
            # Takes a commit, never a path, and refuses to overwrite a local change.
            return None
        creates = "--orphan" in flags or not letters.isdisjoint("bB")
        operand = "--" in flags or any(a is None or not a.startswith("-") for a in rest)
        return "checkout" if operand and not creates else None
    if sub == "switch" and (
        {"--force", "--discard-changes"} & flags or "f" in git_letters(rest, "cC")
    ):
        return "switch --discard-changes"
    if sub == "restore":
        staged_only = {"--staged", "-S"} & flags and not {"--worktree", "-W"} & flags
        return None if staged_only else "restore"
    if sub == "reset" and "--hard" in flags:
        return "reset --hard"
    if sub == "stash" and rest[:1] and rest[0] in {"drop", "clear"}:
        return f"stash {rest[0]}"
    return None


def ssh_target(args):
    """(host, remote words, host was dynamic, no session) of ssh arguments.

    No session means an option before the host queries configuration or a control
    master (-G, -V, -O, -Q) instead of connecting; options in the remote command,
    such as wget -O, do not count.
    """
    index, no_session = 0, False
    while index < len(args):
        value = args[index]
        if value is None:
            # A run-time word is taken as the host, so its remote command is still read.
            return None, args[index + 1 :], True, no_session
        if value == "--":
            index += 1
            break
        if value.startswith("-") and len(value) > 1:
            option = value[1:]
            takes = False
            # Letters after a value option are its value (-oLogLevel=VERBOSE), not flags.
            for position, letter in enumerate(option):
                if letter in SSH_VALUE_OPTIONS:
                    no_session |= letter in {"O", "Q"}
                    takes = position == len(option) - 1
                    break
                no_session |= letter in {"G", "V"}
            index += 2 if takes else 1
            continue
        break
    if index >= len(args):
        return None, [], False, no_session
    if args[index] is None:
        # ssh -- "$host" …: the host after -- is a run-time word as well.
        return None, args[index + 1 :], True, no_session
    return args[index].rsplit("@", 1)[-1], args[index + 1 :], False, no_session


GCLOUD_SSH_VALUES = {"--project", "--zone", "--command"}
GCLOUD_SSH_FLAGS = {"--quiet", "-q", "--tunnel-through-iap", "--internal-ip"}
# ssh options behind `--` that run nothing and open nothing.
GCLOUD_SSH_OPTION = re.compile(
    r"(?:BatchMode|ConnectTimeout|ConnectionAttempts|LogLevel|ServerAlive(?:Interval|CountMax))=\w+"
)


def gcloud_ssh_target(args, texts):
    """(VM, project, remote words) of `gcloud compute ssh`, None unless the VM and --project are
    spelled out and every other word is known. A zone or a command may be a run-time word, but not
    one that may be several (`$Z`, `"$@"`): they could bring a second --project."""
    operands, values, index = [], {}, 0
    while index < len(args):
        arg, text = args[index], texts[index]
        index += 1
        if arg is None and loose(text):
            return None
        if arg == "--":
            rest = args[index:]
            if len(rest) % 2 or any(
                flag != "-o" or option is None or not GCLOUD_SSH_OPTION.fullmatch(option)
                for flag, option in zip(rest[::2], rest[1::2])
            ):
                return None
            break
        if arg in GCLOUD_SSH_FLAGS:
            continue
        if arg is not None and not arg.startswith("-"):
            operands.append(arg)
            continue
        flag, joined, value = (arg or (text or "").lstrip("\"'")).partition("=")
        if flag not in GCLOUD_SSH_VALUES or flag in values:
            return None
        if not joined:
            if arg is None or index >= len(args):
                return None
            value = args[index]
            if value is None and loose(texts[index]):
                return None
            index += 1
        elif arg is None:
            value = None
        if value is not None and any(w.startswith("-") for w in expand_braces(value)):
            return None  # `--zone {z1,--project=other}`
        values[flag] = value
    host = operands[2].rsplit("@", 1)[-1] if len(operands) == 3 else ""
    project = values.get("--project") or ""
    if operands[:2] != ["compute", "ssh"] or not all(
        re.fullmatch(r"[\w.:-]+", name) for name in (host, project)
    ):
        return None
    if host.isdigit() or project.isdigit():
        # The id of a VM or the number of a project does not say which one it is.
        return None
    command = values.get("--command", "")
    return host, project, [] if command == "" else [command]


def positional(args, value_options, long_values=frozenset()):
    """Operands, skipping options and the values of the listed value options."""
    found, index = [], 0
    while index < len(args):
        value = args[index]
        if value is not None and value.startswith("-") and len(value) > 1:
            if value.startswith("--"):
                index += 2 if value in long_values else 1
            else:
                index += 2 if value[-1] in value_options else 1
            continue
        found.append(value)
        index += 1
    return found


def words_of(text):
    """Lower-case name tokens of a word: deploy:prod, db_migrate, build-prod.sh."""
    return set(re.split(r"[\s:_.=/-]", text.lower())) - {""}


def task_names(base, operands):
    """Task operands of runner commands (make deploy release, npm --prefix web run x)."""
    if base in RUNNERS:
        return [o for o in operands if "/" not in o and "=" not in o]
    if base in SCRIPT_RUNNERS | {"mise"}:
        for index, operand in enumerate(operands):
            if operand in {"run", "r"}:
                return operands[index + 1 : index + 2]
    return []


def short_has(word, letters):
    """A short-option word (-uo, -ofile) whose letters include one of letters."""
    return (
        word is not None
        and word.startswith("-")
        and not word.startswith("--")
        and len(word) > 1
        and any(letter in word[1:] for letter in letters)
    )


def loose(text):
    """Whether a run-time word may be no argument or several, by its text."""
    return text is None or isinstance(text, Loose)


def cf_only_shows(args, texts):
    """A cf call that changes nothing: `cf schema …` prints an API schema, --dry-run the request it
    would send. cf reads `--dry-run false` as off. texts holds what a run-time word looks like."""
    if "--" in args:
        # What follows is no option to cf.
        args = args[: args.index("--")]
    operands = positional(args, set("zm"), {"--zone", "--profile", "--mode", "--persist-to"})
    if operands[:1] == ["schema"]:
        return True

    def on(flag):
        # The last one counts, and `--no-dry-run` turns it off.
        if args.count(flag) != 1:
            return False
        spelled = [a if a is not None else (t or "").lstrip("\"'") for a, t in zip(args, texts)]
        if any(a is None and loose(t) for a, t in zip(args, texts)) or any(
            s.startswith((f"{flag}=", f"--no-{flag[2:]}")) for s in spelled
        ):
            return False
        after = args.index(flag) + 1
        # What follows is another option, an operand of the command, or `false`.
        return (
            after == len(args)
            or spelled[after].startswith("--")
            or args[after] not in {None, "", "false"}
        )

    return (operands[:1] or [None])[0] in CF_DRY_RUN and on("--dry-run") or (
        # The server checks the rules and keeps nothing.
        operands[:3] == ["rulesets", "entrypoint", "replace"] and on("--validate-only")
    )


# Strings, quoted names and comments of SQL, in the order a database reads them. A `--` without a
# blank behind it is a comment in PostgreSQL and two minus signs in MySQL.
SQL_QUOTED = re.compile(
    r"'(?:[^']|'')*'|\"(?:[^\"]|\"\")*\"|`[^`]*`|--(?=\s|$)[^\r\n]*|/\*(?![!+])(?:(?!/\*).)*?\*/", re.DOTALL
)
# What the databases may end a quoted text by differently (backslashes, `$$`, `#`, nested comments).
SQL_UNSURE = re.compile(r"[\\$#@'\"`]|--|/\*|\*/")
# What a statement that starts with SELECT or WITH may still change something with, or start another
# statement with: T-SQL needs no semicolon in between.
SQL_CHANGES = re.compile(
    r"\b(?:insert|update|delete|merge|into|share|truncate|create|alter|drop|grant|revoke|deny|exec"
    r"|execute|set|begin|commit|rollback|save|backup|restore|kill|shutdown|reconfigure|dbcc|bulk"
    r"|waitfor|use|declare|receive|enable|disable|openrowset|openquery|opendatasource"
    r"|next\s+value|writetext|updatetext|add|checkpoint)\b",
    re.IGNORECASE,
)
SQL_CALL = re.compile(r"([\w.?]+)\s*\(")
# Words of SQL that a parenthesis may follow, types with a length, and functions that only compute
# or look something up. Any other name (nextval, setval, dblink, a function of the database) may
# change something.
SQL_READS = frozenset(
    """select distinct all from where and or not on using join lateral as with materialized by in
    any some exists over filter within group rollup cube sets partition order having limit offset
    fetch union intersect except case when then else between like ilike similar is values array row
    interval
    varchar char character varying nvarchar nchar numeric decimal float time timestamp timestamptz
    bit binary varbinary datetime
    count sum avg min max string_agg array_agg json_agg jsonb_agg json_object_agg jsonb_object_agg
    bool_and bool_or every group_concat stddev variance percentile_cont percentile_disc mode
    row_number rank dense_rank ntile lag lead first_value last_value
    cast convert coalesce nullif greatest least isnull ifnull if
    abs ceil ceiling floor round trunc mod power sqrt sign log exp
    length char_length octet_length len lower upper initcap left right substr substring trim ltrim
    rtrim btrim lpad rpad concat concat_ws format position strpos split_part regexp_match
    regexp_matches regexp_replace regexp_split_to_array regexp_split_to_table string_to_array
    array_to_string repeat replace reverse translate starts_with md5 sha256 encode decode quote_ident
    quote_literal ascii chr to_hex
    now current_date current_time current_timestamp date_trunc date_part extract age to_char to_date
    to_timestamp to_number make_interval make_date date datediff date_format unix_timestamp
    from_unixtime
    array_length array_position cardinality unnest generate_series
    to_json to_jsonb row_to_json json_build_object jsonb_build_object json_build_array
    jsonb_build_array json_array_elements jsonb_array_elements json_array_elements_text
    jsonb_array_elements_text json_each jsonb_each json_each_text jsonb_each_text json_object_keys
    jsonb_object_keys json_array_length jsonb_array_length json_typeof jsonb_typeof
    json_extract_path_text jsonb_extract_path_text jsonb_pretty json_extract json_unquote
    version current_database current_schema current_schemas current_setting current_user session_user
    pg_typeof pg_backend_pid pg_is_in_recovery pg_postmaster_start_time
    has_table_privilege has_column_privilege has_any_column_privilege has_sequence_privilege
    has_function_privilege has_schema_privilege has_database_privilege pg_has_role
    pg_get_userbyid pg_get_indexdef pg_get_functiondef pg_get_function_arguments
    pg_get_function_identity_arguments pg_get_function_result pg_get_constraintdef pg_get_viewdef
    pg_get_triggerdef pg_get_expr pg_get_serial_sequence pg_get_partkeydef format_type
    obj_description col_description shobj_description to_regclass to_regproc to_regprocedure
    to_regnamespace to_regrole to_regtype pg_size_pretty pg_database_size pg_relation_size
    pg_table_size pg_indexes_size pg_total_relation_size pg_table_is_visible pg_encoding_to_char
    pg_partition_tree pg_blocking_pids""".split()
)
SQL_FLAGS = {
    "--sql",
    "--database",
    "-d",
    "--user",
    "--password-secret-version",
    "--row-limit",
    "--partial-result-mode",
    "--project",
    "--account",
    "--format",
    "--flatten",
    "--verbosity",
}


def known_sql(known, position):
    """Whether the SQL that a helper takes from this argument is the word at this place of its call.
    An unquoted `$X` or `"${a[@]}"` in front of it may be no word or several, and then it may be any
    of the words behind it, which have to read as well; `{a,b}` and `*` are several."""
    before, after = known[: position - 1], known[position:]
    if any(word is None for word, _ in known[position - 1 : position]):
        return False
    if any(word is not None and re.search(r"[{*?\[]", word) for word, _ in before):
        return False
    return all(word is not None or not loose(text) for word, text in before) or all(
        word is not None and only_reads(word) for word, _ in after
    )


def reads_sql(args, texts):
    """`gcloud sql instances execute-sql` whose SQL is spelled out and is one query that only reads:
    a SELECT can change data (`nextval()`, `INTO`, `WITH d AS (DELETE …)`, a function of the
    database), so every word it may do that with has to be a known one."""
    operands, sql, index = [], [], 0
    while index < len(args):
        arg = args[index]
        index += 1
        if arg is None:
            # Where the query runs may be known only at run time, not what it is. An unquoted
            # `--project=$P` counts as one word: a name that holds SQL is no slip.
            known = (texts[index - 1] or "").partition("=")[0].lstrip("\"'")
            if known in SQL_FLAGS - {"--sql"}:
                continue
            if operands[-1:] == ["execute-sql"] and not known.startswith("-"):
                operands.append(None)
                continue
            return False
        if not arg.startswith("-"):
            operands.append(arg)
            continue
        flag, joined, value = arg.partition("=")
        if flag in {"--quiet", "-q"}:
            continue
        if flag not in SQL_FLAGS:
            return False
        if not joined:
            if index >= len(args):
                return False
            value = args[index]
            index += 1
        if flag == "--sql":
            sql.append(value)
    if operands[:1] in (["alpha"], ["beta"]):
        operands = operands[1:]
    return (
        operands[:3] == ["sql", "instances", "execute-sql"]
        and len(sql) == 1
        and sql[0] is not None
        and only_reads(sql[0])
    )


def only_reads(sql):
    if "\\" in sql or sql.startswith("@"):
        return False
    # A quoted name becomes `?`: in front of a parenthesis it is a function no list knows.
    bare = SQL_QUOTED.sub(lambda m: {"'": " 0 ", '"': "?", "`": "?"}.get(m[0][0], " "), sql)
    bare = re.sub(r"\s*\.\s*", ".", re.sub(r";\s*$", "", bare))
    return (
        re.match(r"\s*(?:select|with)\b", bare, re.IGNORECASE) is not None
        and ";" not in bare
        and not SQL_UNSURE.search(bare)
        and not SQL_CHANGES.search(bare)
        and all(call.lower() in SQL_READS for call in SQL_CALL.findall(bare))
    )


def first_verb(args):
    """The first mutating verb before any read verb in verb-first cloud CLIs."""
    skip = False
    for arg in args:
        if skip:
            skip = False
            continue
        if arg is None:
            return None
        if arg.startswith("-"):
            skip = arg in CLOUD_VALUE_OPTIONS
            continue
        if arg in READ_VERBS or arg.startswith(
            ("get-", "list-", "describe-", "print-")
        ):
            return None
        if MUTATE_VERB.fullmatch(arg):
            return arg
    return None


def pip_adds(args):
    """True unless every input comes from -r/-c requirement or constraint files."""
    index = 0
    # Options may come before install (pip -q install -r requirements.txt).
    rest = args[args.index("install") + 1 :] if "install" in args else args
    while index < len(rest):
        value = rest[index]
        if value is None:
            return True
        if value in {"-r", "--requirement", "-c", "--constraint"}:
            index += 2
            continue
        if value in {"-e", "--editable"}:
            return True
        if value.startswith("-"):
            index += 1
            continue
        return True
    return False


# -- MCP ----------------------------------------------------------------------------------


def mcp(tool, targets, decisions):
    parts = tool.split("__")
    if len(parts) < 3 or parts[0] != "mcp":
        return
    server, name = parts[1], "__".join(parts[2:])
    if not matches(server, targets.get("mcp_servers", [])):
        return
    words = re.findall(
        r"[a-z0-9]+", re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name).lower()
    )
    if not words or words[0] not in READ_PREFIXES or MCP_WRITE_TOKENS & set(words):
        decisions.ask(f"MCP tool {name} on prod server {server} may change prod")


def bq_writes(args):
    """True for a bq query that is not a plain SELECT/WITH or that writes a table."""
    operands = [a for a in args if a is None or not a.startswith("-")]
    # Global option values (--project_id p) come before the command, so look for query
    # anywhere rather than first.
    if "query" not in operands:
        return False
    after = operands[operands.index("query") + 1 :]
    if any(
        a is not None
        and a.split("=", 1)[0]
        in {
            "--destination_table",
            "--replace",
            "--append_table",
            "--destination_schema",
        }
        for a in args
    ):
        return True
    sql = after[-1] if after else None
    return (
        sql is None
        or not re.match(r"\s*\(?\s*(select|with)\b", sql, re.IGNORECASE)
        # A script with more statements after the first may change data.
        or re.search(r";\s*\S", sql) is not None
    )


# -- git snapshots ------------------------------------------------------------------------


def resets_branch(sub, rest):
    """switch -C/--force-create and checkout -B point a branch at another commit."""
    if sub == "switch":
        return "C" in git_letters(rest, "cC") or any(
            a is not None and a.split("=", 1)[0] == "--force-create" for a in rest
        )
    return sub == "checkout" and "B" in git_letters(rest, "bB")


def moves_branch(sub, rest):
    """Whether a discard also moves a branch to another commit: `reset --hard <ref>` (a
    bare `reset --hard` or HEAD stays), `switch -f -C` and `checkout -f -B` (the discard
    that also resets a branch; without -f they are no discard)."""
    operands = [a for a in rest if a is None or not a.startswith("-")]
    if sub == "reset":
        return any(a != "HEAD" for a in operands)
    return resets_branch(sub, rest)


def work_tree(path):
    """The root of the repository around a directory, the path itself when it is in none or not
    there."""
    at, parent = None, os.path.realpath(path)
    while parent != at and os.path.isdir(parent):
        at, parent = parent, os.path.dirname(parent)
        if os.path.lexists(os.path.join(at, ".git")):
            return at
    return path


def snapshot(repo, operation, stamp, moves=False, command=""):
    """Keep what a discard in repo loses. None once that is safe, else (whether git finds no work
    tree there, so that nothing is lost, and why nothing was kept)."""

    def git(*args, env=None):
        return subprocess.run(
            [GIT, "-c", "core.hooksPath=/dev/null", "-C", repo, *args],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
            env={**os.environ, **(env or {})},
        )

    if not os.path.isdir(repo):
        return (
            True,
            f"{repo} does not exist, so where git {operation} runs is unknown and "
            "nothing was snapshotted",
        )
    if git("rev-parse", "--is-inside-work-tree").returncode != 0:
        # Either the tracked directory is wrong or git will fail anyway; asking is
        # cheap, a discard without a snapshot is not.
        return (
            True,
            f"{repo} is not a git work tree, so nothing was snapshotted before "
            f"git {operation}",
        )
    if git("rev-parse", "--verify", "-q", "HEAD").returncode != 0:
        # An unborn branch has no commit for git stash create to build on.
        return None
    if operation.startswith("stash"):
        listed = git("stash", "list", "--format=%H")
        if listed.returncode != 0:
            return False, f"could not list stashes before git {operation}"
        commits = listed.stdout.split()
    else:
        # git stash create refreshes the index under .git/index.lock; a timeout would
        # kill it and leave that lock behind, blocking every later git write in the
        # repository. A private copy of the index keeps the real one untouched. copy2
        # keeps the index's mtime: git rechecks a racily clean entry (one not older than
        # the index file) by content, and a fresh mtime on the copy would make it trust
        # the stale stat and miss a same-size edit made in the second of the last commit.
        index = git("rev-parse", "--git-path", "index").stdout.strip()
        index = index if os.path.isabs(index) else os.path.join(repo, index)
        with tempfile.TemporaryDirectory(prefix="agent-guard-") as scratch:
            private = os.path.join(scratch, "index")
            if os.path.isfile(index):
                shutil.copy2(index, private)
            # A file with only a new timestamp makes stash create fail until it is refreshed.
            git("update-index", "-q", "--refresh", env={"GIT_INDEX_FILE": private})
            created = git("stash", "create", env={"GIT_INDEX_FILE": private})
        if created.returncode != 0:
            unmerged = git("ls-files", "-u").stdout.strip()
            state = " while a merge or rebase has unmerged paths" if unmerged else ""
            return False, f"could not snapshot local changes before git {operation}{state}"
        commits = created.stdout.split()[:1]
    for index, commit in enumerate(commits):
        ref = f"refs/agent-safety/{stamp}" + (f"-{index}" if len(commits) > 1 else "")
        updated = git(
            "update-ref", "-m", f"agent-guard before git {operation}", ref, commit
        )
        if updated.returncode != 0:
            return False, f"could not record a snapshot before git {operation}"
        log(f"{repo} {ref} {commit} before git {operation}")
    if moves:
        # The discard moves a branch, maybe not the checked-out one (`git checkout main
        # && git reset --hard origin/main`, `switch -f -C main ref`), and unpushed commits
        # would be left to the reflog. Keep HEAD (with local changes the stash commit has
        # HEAD as its parent) and every local branch the command text names.
        saved = []
        if not commits:
            saved.append(("HEAD", "head", git("rev-parse", "--verify", "-q", "HEAD").stdout.strip()))
        listed = git("for-each-ref", "--format=%(objectname) %(refname:lstrip=2)", "refs/heads")
        if listed.returncode != 0:
            return False, f"could not list the branches before git {operation}"
        for line in listed.stdout.splitlines():
            commit, _, name = line.partition(" ")
            # `-Cmain` and `-Bmain` name main too.
            before = r"(?:(?<![\w./-])|(?<!\S)-\w*[BC])"
            if name and re.search(rf"{before}{re.escape(name)}(?![\w./-])", command):
                saved.append((f"branch {name}", f"branch-{len(saved)}", commit))
        for label, suffix, commit in saved:
            ref = f"refs/agent-safety/{stamp}-{suffix}"
            updated = git(
                "update-ref", "-m", f"agent-guard before git {operation}", ref, commit
            )
            if not commit or updated.returncode != 0:
                return False, f"could not record {label} before git {operation}"
            log(f"{repo} {ref} {commit} before git {operation} ({label})")
    return None


def log(line):
    try:
        os.makedirs(STATE, exist_ok=True)
        with open(
            os.path.join(STATE, "snapshots.log"), "a", encoding="utf-8"
        ) as handle:
            handle.write(f"{datetime.now().isoformat(timespec='seconds')} {line}\n")
    except OSError:
        pass


# -- cloud permits ------------------------------------------------------------------------
#
# A permit is a JSON file the owner approved writing (see the header). The coverage rules
# are closed: a gcloud command is covered only when the hook has read every word of it
# literally (gcloud_read), its command path is in PERMIT_TABLE and no word changes scope,
# identity or endpoint; anything else is not covered.


def permit_content(data):
    """(projects, expires) of a permit object, or None when it is not a valid one."""
    if not isinstance(data, dict) or not set(data) <= PERMIT_KEYS:
        return None
    if data.get("tool") != "gcloud" or not isinstance(data.get("note", ""), str):
        return None
    projects, expires = data.get("projects"), data.get("expires")
    if (
        not isinstance(projects, list)
        or not 1 <= len(projects) <= PERMIT_MAX_PROJECTS
        or not all(
            isinstance(p, str) and PERMIT_PROJECT.fullmatch(p) for p in projects
        )
        or not isinstance(expires, str)
    ):
        return None
    try:
        when = datetime.fromisoformat(expires)
    except ValueError:
        return None
    if when.tzinfo is None or when.utcoffset() is None:
        return None
    return projects, when


def permit_live(now, mtime, expires):
    """mtime <= now < min(expires, mtime + 8 hours); all in epoch seconds."""
    return mtime <= now < min(expires, mtime + PERMIT_MAX_SECONDS)


def permit_verdict(name, raw, mtime, now):
    """(projects, end of the window in epoch seconds, None) when a file of that name and
    those bytes, last modified at mtime, counts at now; else (None, None, the reason). Used
    by the reader and by the dialog for a write, so what the dialog promises is what counts."""
    if not name.endswith(".json"):
        return None, None, "its name does not end in .json"
    if len(raw) > PERMIT_MAX_BYTES:
        return None, None, "it is larger than 16 KiB"
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None, None, "it is not UTF-8"
    if text.startswith("\ufeff"):
        return None, None, "it starts with a byte order mark"
    try:
        content = permit_content(json.loads(text))
    except (ValueError, RecursionError):
        return None, None, "it is not a valid cloud permit (not JSON)"
    if content is None:
        return None, None, "it is not a valid cloud permit (keys, projects or expires)"
    projects, expires = content
    try:
        end = expires.timestamp()
    except (ValueError, OverflowError, OSError):
        return None, None, "it is not a valid cloud permit (expires out of range)"
    if not permit_live(now, mtime, end):
        return None, None, "it is already outside its window (expired)"
    return set(projects), min(end, mtime + PERMIT_MAX_SECONDS), None


def read_permits(now):
    """([(file name, set of projects)] for every permit file that counts now, notes on
    files or the directory ignored for owner, mode or link-count reasons). Any problem
    with the directory or a file means that permit does not exist. A relative path (an
    unset or relative XDG_STATE_HOME) is no permit directory."""
    if not os.path.isabs(PERMITS):
        return [], []
    try:
        directory = os.open(
            PERMITS, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK
        )
    except OSError:
        return [], []
    found, notes = [], []
    try:
        info = os.fstat(directory)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
            return [], []
        if info.st_mode & 0o022:
            return [], ["the permits directory is group or world writable"]
        names = sorted(n for n in os.listdir(directory) if n.endswith(".json"))
        if len(names) > PERMIT_MAX_LISTED:
            return [], ["the permits directory holds too many files"]
        # The newest files count, so that old ones cannot push a new one out.
        newest = []
        for name in names:
            try:
                newest.append(
                    (os.stat(name, dir_fd=directory, follow_symlinks=False).st_mtime, name)
                )
            except OSError:
                continue
        newest.sort(key=lambda item: (-item[0], item[1]))
        for name in [n for _, n in newest[:PERMIT_MAX_FILES]]:
            try:
                permit = read_permit(directory, name, now, notes)
            except Exception:  # noqa: BLE001 - a broken file is no permit
                continue
            if permit:
                found.append((name, permit))
    except OSError:
        return [], []
    finally:
        os.close(directory)
    return found, notes


def read_permit(directory, name, now, notes):
    descriptor = os.open(
        name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory
    )
    try:
        info = os.fstat(descriptor)
        if stat.S_ISREG(info.st_mode):
            if info.st_nlink != 1:
                notes.append(f"{name} has more than one link")
            elif info.st_uid != os.geteuid():
                notes.append(f"{name} is not owned by you")
            elif info.st_mode & 0o022:
                notes.append(f"{name} is group or world writable")
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o022
        ):
            return None
        raw = os.read(descriptor, PERMIT_MAX_BYTES + 1)
    finally:
        os.close(descriptor)
    return permit_verdict(name, raw, info.st_mtime, now)[0]


WORD_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_@%+=:,./^-")
REDIRECT = re.compile(r"<<<|<<-?|<(?![<>(])|&>>?|[0-9]?(?:>>|>&|>)")


def gcloud_read(text):
    """Read one command from the start of text to its real end, by the shell's rule:
    (words, words after the first redirect) when it is nothing but plain words (letters,
    digits and `_@%+=:,./^-`, single-quoted runs, double-quoted runs without $, backtick or
    backslash), separated by blanks or a backslash-newline between two words, with redirects
    (`>`, `>>`, `2>&1`, `&>`, `< file`, `<<< text`, `<<WORD`); None otherwise. The command
    ends at an unquoted `;`, `|`, `&` that is no redirect, `)`, a comment, a newline or the
    end of the text. Run-time words, globs, braces, `~` and a backslash inside a word fail."""
    words, trailing, index, size, redirected = [], [], 0, len(text), False

    def read(index):
        start, parts = index, []
        while index < size:
            char = text[index]
            if char in WORD_CHARS:
                parts.append(char)
                index += 1
            elif char in "'\"":
                end = text.find(char, index + 1)
                if end < 0:
                    return None
                body = text[index + 1 : end]
                if char == '"' and any(c in body for c in "$`\\"):
                    return None
                parts.append(body)
                index = end + 1
            else:
                break
        return None if index == start else ("".join(parts), index)

    while True:
        while index < size and text[index] in " \t":
            index += 1
        if index >= size:
            return words, trailing
        if text.startswith("\\\n", index):
            if text[index - 1] not in " \t":
                return None
            index += 2
            continue
        match = REDIRECT.match(text, index)
        if match:
            redirected = True
            index = match.end()
            while index < size and text[index] in " \t":
                index += 1
            target = read(index)
            if target is None:
                return None
            index = target[1]
            continue
        char = text[index]
        if char in ";|)&\n":
            return words, trailing
        if char == "#":
            if text[index - 1] in " \t\n":
                return words, trailing
            return None
        word = read(index)
        if word is None:
            return None
        (trailing if redirected else words).append(word[0])
        index = word[1]


def gcloud_command_name(words):
    """The command path and verb of a gcloud command (no flags, no values), for the log."""
    start = 1
    while start < len(words) and words[start] is not None and words[start].startswith("-"):
        start += 2 if words[start] in PERMIT_PRE_VALUES else 1
    end = gcloud_path_end(words)
    return " ".join(w for w in words[start : end or start + 3] if w is not None)


def credential_piece(piece, cwd):
    """True when a word, or a part of it split at = , or :, is a credential path or a
    human-controlled switch; a relative piece is joined to the tracked directory, and when
    that is unknown a piece that looks like a path is not trusted."""
    if not piece:
        return False
    path = expand_home(piece)
    if not path.startswith("/"):
        if cwd is None:
            return "." in path or "/" in path
        path = posixpath.join(cwd, path)
    path = posixpath.normpath(path)
    if human_switch(path):
        return True
    if exception_holds(path):
        return False
    roots, allowed = credential_roots(), credential_exceptions()

    def under(candidate, prefixes):
        return any(candidate == r or candidate.startswith(r + "/") for r in prefixes)

    return any(under(p, roots) and not under(p, allowed) for p in path_aliases(path))


def gcloud_path_end(words):
    """The index after the command path and verb, or None when the words before it or the
    path are not in PERMIT_TABLE (a run-time word there cannot be read)."""
    index = 1
    while index < len(words):
        word = words[index]
        if word is None:
            return None
        if word in {"--quiet", "-q"}:
            index += 1
        elif word in PERMIT_PRE_VALUES:
            index += 2
        elif word.partition("=")[0] in PERMIT_PRE_VALUES and "=" in word:
            index += 1
        else:
            break
    if index < len(words) and words[index] in {"alpha", "beta"}:
        index += 1
    rest = words[index:]
    for path, verbs in sorted(PERMIT_TABLE.items(), key=lambda item: -len(item[0])):
        size = len(path)
        if (
            len(rest) > size
            and tuple(rest[:size]) == path
            and rest[size] in verbs.split()
        ):
            return index + size + 1
    return None


def flags_closed(words):
    """False when a word starts with `-` and is neither -q, a bare `-` nor --name (or
    --name=value) with name in PERMIT_FLAGS."""
    for word in words[1:]:
        if word is None or not word.startswith("-") or word == "-":
            continue
        name = word.partition("=")[0]
        if name != "-q" and not (name.startswith("--") and name[2:] in PERMIT_FLAGS):
            return False
    return True


def scope_text_hit(text, project, cwd, split):
    """True when the text names another scope, project, registry, public group or a
    credential path or switch."""
    lower = text.lower()
    if any(mark in lower for mark in PERMIT_FORBIDDEN_TEXT) or PERMIT_SCOPE_NAME.search(lower):
        return True
    if any(named != project for named in re.findall(r"projects/([^/\s'\"]*)", lower)):
        return True
    return any(credential_piece(piece, cwd) for piece in re.split(split, text))


def gcloud_facts(words, assignments, cwd=None):
    """(state, project) for one gcloud command: "covered" (a permit listing the project
    covers it), "soft" (only run-time words, words after a redirect or the project keep it
    from being covered: the agent is told to write them out) or "hard" (a permit never
    covers it). The project is the literal id of exactly one --project, else None."""
    source, span = getattr(words, "source", None), getattr(words, "span", None)
    if assignments or not words or words[0] != "gcloud" or source is None:
        return "hard", None
    if gcloud_path_end(words) is None:
        return "hard", None
    read = gcloud_read(source)
    if read is not None and list(words) in (read[0], read[0] + read[1]):
        every = read[0] + read[1]
        if not flags_closed(every):
            return "hard", None
        if cwd is None and (
            PERMIT_RELATIVE_FILE.search("\n".join(every)) or PERMIT_RELATIVE_INPUT.search(source)
        ):
            return "hard", None
        count = sum(1 for w in every if w == "--project" or w.startswith("--project="))
        project = None
        if count == 1:
            for index, word in enumerate(every):
                if word == "--project" and index + 1 < len(every):
                    project = every[index + 1]
                elif word.startswith("--project="):
                    project = word.partition("=")[2]
        if scope_text_hit("\n".join(every), project, cwd, r"[=,:\n]+"):
            return "hard", None
        if project is not None and not read[1]:
            return "covered", project
        return "soft", project
    # Not readable: the agent can only be asked to write out run-time words or the project.
    if not flags_closed(words):
        return "hard", None
    for name in re.findall(r"(?<![A-Za-z0-9_-])--[A-Za-z0-9][A-Za-z0-9-]*", span or source):
        if name[2:].lower() not in PERMIT_FLAGS:
            return "hard", None
    count = sum(1 for w in words if w == "--project" or (w and w.startswith("--project=")))
    project = None
    if count == 1:
        for index, word in enumerate(words):
            if word == "--project" and index + 1 < len(words):
                project = words[index + 1]
            elif word is not None and word.startswith("--project="):
                project = word.partition("=")[2]
    if scope_text_hit(span or source, project, cwd, r"[\s'\"=,:]+"):
        return "hard", None
    if None in words or project is None or re.search(r"\$\{?HOME\b", span or source):
        return "soft", project
    return "hard", None


def prod_hit(text, values):
    """G4: a prod value without glob characters is a case-insensitive substring bounded by
    non-alphanumerics; a glob matches every maximal run of letters, digits and `._-` and
    the parts of the run split on `-`, `_` and `.`."""
    lower = text.lower()
    runs = re.findall(r"[A-Za-z0-9._-]+", text)
    for value in values:
        if not value:
            continue
        if any(char in value for char in "*?["):
            for run in runs:
                for piece in [run, *[p for p in re.split(r"[-_.]", run) if p]]:
                    if fnmatch.fnmatchcase(piece, value) or fnmatch.fnmatchcase(
                        piece.lower(), value.lower()
                    ):
                        return True
        elif re.search(
            r"(?<![a-z0-9])" + re.escape(value.lower()) + r"(?![a-z0-9])", lower
        ):
            return True
    return False


GCLOUD_DEFINITION = re.compile(
    r"\bfunction\s+gcloud\b|\bgcloud\s*\(\s*\)|\balias\s+(?:-\S+\s+)*gcloud\b",
    re.IGNORECASE,
)


def settle_cloud(decisions, command, values, reliable=True):
    """Pass or deny the gcloud cloud asks of this call on a live permit; anything that
    cannot be decided leaves the asks as they are."""
    records = decisions.clouds
    if not reliable:
        return
    reasons = {record["reason"] for record in records}
    if any(ask not in reasons for ask in decisions.asks):
        return
    if not running_under_claude() or any(r["state"] == "hard" for r in records):
        return
    if not values:
        return  # no production list: nothing says what must stay uncovered
    if (
        "cloudsdk_" in command.lower()
        or decisions.identity
        or GCLOUD_DEFINITION.search(command)
        # `shop-pr'od'` spells the value only without its quotes.
        or any(prod_hit(text, values) for text in (command, PERMIT_QUOTES.sub("", command)))
    ):
        return
    permits, notes = read_permits(time_now())
    if not settled(decisions, records, permits) and notes:
        why = f" (a permit file was ignored: {'; '.join(notes[:3])})"
        decisions.asks[:] = [
            ask + why if ask in reasons else ask for ask in decisions.asks
        ]


def settled(decisions, records, permits):
    """True when the call passed or was denied; False leaves the asks as they are."""
    if not permits:
        return False
    passed, soft = [], False
    for record in records:
        if record["project"] is not None:
            name = next((n for n, p in permits if record["project"] in p), None)
            if name is None:
                return False
            passed.append((name, record))
        if record["state"] == "soft":
            soft = True
    if soft:
        covered = sorted(set().union(*(p for _, p in permits)))
        decisions.deny(PERMIT_DENY.format(projects=", ".join(covered)))
        return True
    decisions.asks.clear()
    for name, record in passed:
        permit_log(f"{name} {record['project']} {record['summary']}")
    return True


def time_now():
    return datetime.now().timestamp()


def permit_log(line):
    """Append to permits.log; refuses a symlink or a non-regular file, and a failed write
    never changes the decision."""
    try:
        os.makedirs(STATE, exist_ok=True)
        descriptor = os.open(
            os.path.join(STATE, "permits.log"),
            os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
            0o600,
        )
    except OSError:
        return
    try:
        info = os.fstat(descriptor)
        if stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
            stamp = datetime.now().isoformat(timespec="seconds")
            os.write(descriptor, f"{stamp} {line}\n".encode())
    except OSError:
        pass
    finally:
        os.close(descriptor)


def in_permits(path):
    """True for a normalised absolute path inside the cloud permit directory, as given or
    with symlinks resolved, compared to the directory as given and resolved."""
    real = os.path.join(os.path.realpath(posixpath.dirname(path)), posixpath.basename(path))
    roots = {PERMITS.casefold(), os.path.realpath(PERMITS).casefold()}
    return any(
        candidate.casefold().startswith(root + "/")
        for candidate in (path, real)
        for root in roots
    )


def read_reliably(parser, command):
    """Whether the hook read the whole call as the shell does: the parser and the shell agree
    to the end of the text (a heredoc may not be what the parser says) and no node is one the
    parser is known to misread. A live permit is not used otherwise."""
    try:
        data = command.encode("utf-8")
        nodes = list(_walk(parser.parse(data).root_node))
        return _reliable_end(nodes, data) == len(data) and not any(map(_misread, nodes))
    except TimeoutError:
        raise
    except Exception:  # noqa: BLE001
        return False


def permit_write_reason(tool, path, target, tool_input):
    """The dialog text for a write inside the permits directory (it asks in any case). target is
    path as in_permits saw it."""
    end = "production projects are never covered"
    name = posixpath.basename(target)
    flaw = None
    # Case-folded like in_permits: APFS writes Agent-Guard-Permits/x.json to the real directory.
    here = os.path.realpath(posixpath.dirname(target)).casefold()
    if here != os.path.realpath(PERMITS).casefold():
        flaw = "it is not directly in the permits directory"
    elif tool != "Write" and not name.endswith(".json"):
        flaw = "its name does not end in .json"
    if tool != "Write":
        if flaw:
            return f"{tool} changes {path}, which will have no effect: {flaw}; {end}"
        return (
            f"{tool} changes {path}, a cloud permit; the eight-hour window restarts from the "
            f"edit and the edited file decides which projects pass; {end}"
        )
    content = tool_input.get("content")
    now = time_now()
    if flaw is None:
        if not isinstance(content, str):
            flaw = "it is not a valid cloud permit (no text)"
        else:
            projects, until, flaw = permit_verdict(name, content.encode("utf-8"), now, now)
    if flaw is None:
        try:
            stamp = datetime.fromtimestamp(until).astimezone().isoformat(timespec="minutes")
        except (ValueError, OverflowError, OSError):
            flaw = "it is not a valid cloud permit (expires out of range)"
    if flaw is not None:
        return f"Write writes {path}, which will have no effect: {flaw}; {end}"
    listed = ", ".join(sorted(projects))
    targets = load_targets()
    values = targets["values"] if targets else []
    blocked = sorted(p for p in projects if prod_hit(p, values))
    note = ""
    if not values:
        note = (
            "; there is no production list (values in prod-targets.toml), so the permit "
            "will cover nothing"
        )
    elif blocked and len(blocked) == len(projects):
        note = (
            f"; every listed project matches the production list ({', '.join(blocked)}), "
            "so the permit will cover nothing"
        )
    elif blocked:
        note = f"; {', '.join(blocked)} match the production list and keep asking"
    return (
        f"Write writes {path}, a cloud permit: gcloud changes in {listed} pass without "
        f"asking until {stamp} (at most 8 hours after the write){note}; {end}"
    )


# -- entry --------------------------------------------------------------------------------


def field(payload, snake, camel, default=None):
    return payload.get(snake, payload.get(camel, default))


def load_targets():
    try:
        with open(TARGETS, "rb") as handle:
            data = tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError):
        return None
    return {
        k: [str(v) for v in data.get(k, [])]
        for k in ("ssh_hosts", "mcp_servers", "values")
    }


def emit(decision, reasons):
    print(
        json.dumps(
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": decision,
                    "permissionDecisionReason": "agent-guard: " + "; ".join(reasons),
                }
            }
        )
    )


def timeout(_signum, _frame):
    raise TimeoutError


# A library call (os.path.realpath) can swallow the first TimeoutError, which is an OSError, so
# the timer fires again every few tenths of a second until the exception is caught in main().
TIMER_REPEAT = 0.25


# -- literal variables ------------------------------------------------------------------------

LITERAL_VALUE = re.compile(r"[A-Za-z0-9_./@+:-]+")
PLAIN_USE = re.compile(rb"\$(?:([A-Za-z_]\w*)|\{([A-Za-z_]\w*)\})")
# Names the shell itself changes, or ties to another name, so the text alone does not prove
# their value (BASH_* too).
SHELL_SET_NAMES = frozenset(
    "_ PWD OLDPWD REPLY MAPFILE OPTARG OPTIND RANDOM SRANDOM SECONDS LINENO EPOCHSECONDS"
    " EPOCHREALTIME BASHPID HISTCMD FUNCNAME GROUPS DIRSTACK SHLVL PPID UID EUID GID EGID"
    " COLUMNS LINES USERNAME SHELLOPTS BASHOPTS PIPESTATUS COPROC HISTCHARS HISTSIZE SAVEHIST"
    " ERRNO MATCH MBEGIN MEND match mbegin mend status pipestatus argv histchars path fpath"
    " cdpath manpath mailpath module_path fignore psvar watch prompt dirstack".split()
)
# Words of the shell's grammar: a command that carries one as its name is a compound command
# the parser misread (`time { a; }` ends in a command named `}`).
RESERVED = frozenset(
    "{ } if then elif else fi for while until do done case esac select function".split()
)
# Prefixes that leave the command after them in this shell.
IN_SHELL_PREFIXES = frozenset({"time", "-p", "--", "command", "builtin", "noglob", "nocorrect"})
DECLARATIONS = frozenset({"export", "declare", "typeset", "readonly", "local"})
# Nodes whose children are the words of one line.
WORD_LISTS = frozenset(
    {"command", "declaration_command", "unset_command", "file_redirect", "redirected_statement"}
)
CD = frozenset({"cd", "pushd"})
CD_WORD = re.compile(r"(?<![\w./-])(?:cd|pushd)(?![\w./-])", re.ASCII)
PRINTF_TO_UNKNOWN = re.compile(r"printf\s+-v\s*[\"']?[$`]")
LITERAL_USE_PARENTS = {"command", "variable_assignment", "file_redirect"}
HEREDOC_START = re.compile(rb"(?<!<)<<(?!<)")
# CR, no-break and full-width spaces and the like: tree-sitter reads them as blank space, bash and zsh
# as part of a word.
ODD_SPACE = re.compile(r"[^\S \t\n]|\ufeff")
WORD_TOKEN = re.compile(r"(?<![\w./@%-])\w+(?!\w)", re.ASCII)
# From the start of a word only: tried from every letter of a long hex line it takes seconds.
STEPPED = re.compile(r"(?<!\w)([A-Za-z_]\w*)(?=\+\+|--)|(?:\+\+|--)([A-Za-z_]\w*)", re.ASCII)
DASH_WORD = re.compile(r"(?<!\S)-(\w+)(?!\w)", re.ASCII)


def _walk(node):
    stack = [node]
    while stack:
        node = stack.pop()
        yield node
        stack.extend(reversed(node.children))


def _words(command):
    """The words of a command node without quotes and backslashes (`\\cd` is cd), None for one
    known only at run time."""
    words = []
    for index, child in enumerate(command.children):
        if command.field_name_for_child(index) in {"name", "argument"}:
            text = child.text.decode("utf-8", "replace")
            words.append(None if re.search(r"[$`]", text) else re.sub(r"[\"'\\]", "", text))
    return words


def _misread(node):
    """Whether the parser read the structure wrong here: two lines joined into one command (it
    can drop the newline after a pipeline of three stages and before a line that starts with a
    backslash), or a compound command after `time` or `!` split into plain ones."""
    if node.type not in WORD_LISTS:
        return False
    for left, right in zip(node.children, node.children[1:]):
        gap = node.text[left.end_byte - node.start_byte : right.start_byte - node.start_byte]
        if re.search(rb"(?<!\\)\n", gap) or right.text.startswith(b"\n"):
            return True
    return node.type == "command" and not RESERVED.isdisjoint(_words(node)[:1])


def _writes_unseen(node):
    """Whether this shell may write a name here that the text never spells: code from
    elsewhere, or a declaration whose name is an expansion."""
    if node.type == "declaration_command":
        return any(
            child.type != "variable_assignment" and re.search(rb"[$`]", child.text)
            for child in node.named_children
        )
    if node.type != "command":
        return False
    words = _words(node)
    while words and words[0] in IN_SHELL_PREFIXES:
        words = words[1:]
    return bool(words) and (
        words[0] in {"eval", "source", "."} or words[0] in DECLARATIONS and None in words
    )


def _runs_its_arguments(nodes):
    """`run() { "$@"; }; run . ./env.sh`: a function that runs its arguments is given code from
    elsewhere."""
    functions = {
        node.child_by_field_name("name").text.decode("utf-8", "replace")
        for node in nodes
        if node.type == "function_definition"
    }
    commands = [node for node in nodes if node.type == "command"]
    return any(
        re.match(rb"\"?\$\{?[@*\d]", (node.child_by_field_name("name") or node).text)
        for node in commands
    ) and any(
        words[0] in functions and {"eval", "source", "."} & set(words[1:])
        for words in map(_words, commands)
        if words
    )


def _certain(node, parents):
    """Whether the node's statement runs for sure: nothing runs before it inside the
    statement, it sits directly in one of the parent types, and it is not backgrounded."""
    listed = False
    while node.parent.type in {"variable_assignments", "redirected_statement"} or (
        # The first of `a && b 2>&1 | c`, which the parser reads as one pipeline (Shell.left).
        (node.parent.type == "list" or node.parent.type == "pipeline" and listed)
        and node.parent.children[0] == node
    ):
        listed |= node.parent.type == "list"
        node = node.parent
    after = node.next_sibling
    return node.parent.type in parents and not (after is not None and after.type == "&")


def _sure_cd(node):
    """A plain cd that surely runs, so the directory tracking is right to follow it."""
    return (
        node.type == "command"
        and not CD.isdisjoint(_words(node)[:1])
        and _certain(node, {"program", "subshell", "command_substitution"})
    )


# The next three are cached since a word or a command may hold thousands of uses.
@functools.cache
def _globs(word, data):
    """Whether an unquoted word holds a brace or tilde besides the braces of `${NAME}`."""
    text = re.sub(rb"\$\{\w+\}", b"", data[word.start_byte : word.end_byte])
    return re.search(rb"[{}~]", text) is not None


@functools.cache
def _doubtful_code(word, data, parser):
    """Whether code the word may hold changes directory in a way the tracking cannot follow, or
    is misread: every cd it spells has to be a sure one of its double-quoted code."""
    text = data[word.start_byte : word.end_byte].decode("utf-8")
    spelled = len(CD_WORD.findall(text))
    if word.type != "string":
        return bool(spelled)
    code = unescape_double(text[1:-1]).encode("utf-8")
    nodes = list(_walk(parser.parse(code).root_node))
    return spelled != sum(map(_sure_cd, nodes)) or any(map(_misread, nodes))


@functools.cache
def _doubtful_cd(command):
    """Whether the command is a cd that something may skip, or that a wrapper runs (zsh's
    `command cd` is external)."""
    return (
        command.type == "command"
        and not CD.isdisjoint(_words(command))
        and not _sure_cd(command)
    )


def _replaceable(use, data, splits, parser):
    after = data[use.end_byte : use.end_byte + 1]
    if data[use.start_byte + 1 : use.start_byte + 2] != b"{" and (
        after in {b":", b"["}
        or after >= b"\x80"
        # The name may go on in the next line.
        or data.startswith(b"\\\n", use.end_byte)
    ):
        return False
    top, quoted = use, False
    while top.parent.type in {"string", "concatenation"}:
        top = top.parent
        quoted |= top.type == "string"
    if not quoted and (splits or after in {b"<", b">"} or _globs(top, data)):
        return False
    return (
        top.parent.type in LITERAL_USE_PARENTS
        and not _doubtful_code(top, data, parser)
        and not _doubtful_cd(top.parent)
    )


def _render(data, edits, start, end):
    out, at = b"", start
    for left, right, text in sorted(edits):
        if start <= left and right <= end:
            out += data[at:left] + text.encode()
            at = right
    return (out + data[at:end]).decode("utf-8")


def _reliable_end(nodes, data):
    """The offset up to which the parser and the shell read the same text: the end, or the
    first `<<` when a heredoc may not be what the parser says. A plain line scan has to end it
    on the parser's line, its own line has to stand alone (after `<<EOF &&` the parser takes the
    data's first line for the next command), and every other `<<` has to be plain data."""
    first = HEREDOC_START.search(data)
    if first is None:
        return len(data)
    lines, known, plain = data.split(b"\n"), set(), []
    offsets = list(itertools.accumulate((len(line) + 1 for line in lines), initial=0))
    for node in nodes:
        if node.type != "heredoc_redirect":
            continue
        parts = {c.type: c for c in node.children}
        start, end = parts.get("heredoc_start"), parts.get("heredoc_end")
        word = start is not None and re.fullmatch(rb"(['\"]?)(\w+)\1", start.text)
        if not word or end is None:
            return first.start()
        own = start.start_point[0]
        if any(
            c.end_point[0] != own
            for c in node.children
            if c.type not in {"heredoc_body", "heredoc_end"}
        ):
            return first.start()
        tabs = b"\t" if "<<-" in parts else b""
        row = next(
            (
                r
                for r in range(own + 1, len(lines))
                if (lines[r].lstrip(tabs) if tabs else lines[r]) == word[2]
            ),
            None,
        )
        if row != end.start_point[0] or not word[1] and lines[row - 1].endswith(b"\\"):
            return first.start()
        known.add(node.start_byte)
        body = (offsets[own + 1], offsets[row])
        if word[1] or not re.search(rb"\$\(|`", data[slice(*body)]):
            plain.append(body)
    for match in HEREDOC_START.finditer(data):
        at = match.start()
        if at not in known and not any(low <= at < high for low, high in plain):
            return first.start()
    return len(data)


def substitute_literals(source, parser):
    """The command with `$NAME` and `${NAME}` replaced by the literal a NAME has when the
    text alone proves it (see the header), or the source unchanged. Any failure leaves the
    source as it was; the analysis then asks as it always did."""
    try:
        return _substitute_literals(source, parser)
    except TimeoutError:
        raise
    except Exception:  # noqa: BLE001
        return source


def _substitute_literals(source, parser):
    if ODD_SPACE.search(source) or PRINTF_TO_UNKNOWN.search(source):
        return source
    data = source.encode("utf-8")
    nodes, uses = list(_walk(parser.parse(data).root_node)), {}
    if any(_misread(node) or _writes_unseen(node) for node in nodes) or _runs_its_arguments(nodes):
        return source
    for node in nodes:
        found = (
            PLAIN_USE.fullmatch(data[node.start_byte : node.end_byte])
            if node.type in {"simple_expansion", "expansion"}
            else None
        )
        if found:
            uses.setdefault((found[1] or found[2]).decode(), []).append(node)
    # Every spelling of a name in the text, counted once: whole words, and the tail of a dash
    # word (`read -raNAME`, `printf -vNAME`).
    mentions = collections.Counter(WORD_TOKEN.findall(source))
    for tail in DASH_WORD.findall(source):
        mentions.update(name for name in uses if tail != name and tail.endswith(name))
    stepped = {before or after for before, after in STEPPED.findall(source)}
    reliable = _reliable_end(nodes, data)
    edits = []
    assigned = collections.defaultdict(list)
    for node in nodes:
        if node.type == "variable_assignment":
            assigned[data[node.start_byte : node.end_byte]].append(node)
    # Written again, the same literal changes nothing: one entry for all of them.
    for node, *again in assigned.values():
        name = data[node.start_byte : node.end_byte].split(b"=")[0].decode()
        value = node.child_by_field_name("value")
        if name not in uses or value is None or name in SHELL_SET_NAMES or name in stepped:
            continue
        if name.startswith("BASH_"):
            continue
        if mentions[name] != 1 + len(again) + len(uses[name]):
            continue
        if not all(_certain(n, {"program"}) for n in (node, *again)):
            continue
        text = _render(data, edits, value.start_byte, value.end_byte)
        if text.startswith("~/") and HOME and not re.search(r"\bHOME=", source):
            text = shlex.quote(HOME) + text[1:]
        try:
            words = shlex.split(text)
        except ValueError:
            continue
        if not words or not LITERAL_VALUE.fullmatch(words[0]):
            continue
        for use in uses[name]:
            if (
                node.end_byte <= use.start_byte
                and use.end_byte <= reliable
                and _replaceable(use, data, "IFS" in source, parser)
            ):
                edits.append((use.start_byte, use.end_byte, words[0]))
    if not edits:
        return source
    result = _render(data, edits, 0, len(data))
    # Text the parser cannot read is not checked at all, so a rewrite that breaks the parse
    # would hide the whole call.
    return source if parser.parse(result.encode()).root_node.has_error else result


def analyse(payload, decisions):
    if not isinstance(payload, dict):
        decisions.ask("hook input is not an object")
        return
    tool = field(payload, "tool_name", "toolName", "")
    tool_input = field(payload, "tool_input", "toolInput", {})
    if tool in EDIT_TOOLS:
        path = None
        if isinstance(tool_input, dict):
            path = tool_input.get("file_path") or tool_input.get("notebook_path")
        cwd = payload.get("cwd") if isinstance(payload.get("cwd"), str) else None
        if not isinstance(path, str):
            decisions.ask(f"{tool} has no file path to check")
        elif in_permits(tool_path(path, cwd)):
            decisions.ask(permit_write_reason(tool, path, tool_path(path, cwd), tool_input))
        elif human_switch(tool_path(path, cwd)):
            decisions.ask(
                f"{tool} writes {path}, a Claude setting or hook switch the user controls"
            )
        return
    if tool in FILE_READ_TOOLS:
        cwd = payload.get("cwd") if isinstance(payload.get("cwd"), str) else None
        credential_read(tool, tool_input, cwd, decisions)
        return
    targets = load_targets()
    if targets is None:
        decisions.ask(f"prod target list {TARGETS} is missing or invalid")
        return
    if isinstance(tool, str) and tool.startswith("mcp__"):
        mcp(tool, targets, decisions)
        return
    if tool not in {"Bash", "run_terminal_command"}:
        return
    command = tool_input.get("command") if isinstance(tool_input, dict) else None
    if not isinstance(command, str) or len(command) > MAX_BYTES:
        decisions.ask("shell command is missing or too large to check")
        return
    if "agent-guard-permits" in command.lower():
        decisions.ask(
            "the command names agent-guard-permits, the cloud permit directory: only a "
            "write the owner approved may create or renew a permit"
        )
    cwd = payload.get("cwd") if isinstance(payload.get("cwd"), str) else os.getcwd()
    # The kura runner (--pydeps) already put the tree-sitter packages on sys.path; a failed
    # import falls through to analyse()'s generic handler, which asks.
    import tree_sitter_bash
    from tree_sitter import Language, Parser

    shell = Shell(
        Parser(Language(tree_sitter_bash.language())),
        decisions,
        targets,
        cwd,
        sandboxed_claude(tool_input, cwd),
    )
    # A text the parser reads wrong is judged in another spelling, but gets no cloud permit.
    whole = shell.readable(command) == command
    command = substitute_literals(shell.readable(command), shell.parser)
    shell.analyse(command)
    if decisions.denies:
        return
    stamp = datetime.now().strftime("%Y%m%dT%H%M%S") + f"-{os.getpid()}"
    kept = {}
    for repos, operation, moves, runs in decisions.discards:
        problems = []
        if any(repo is None for repo, _ in repos):
            unknown = f"cannot tell which repository git {operation} runs in to snapshot it"
            repos, problems = set(), [(False, unknown)]
        for repo, fresh in sorted(repos):
            # The directories of a repository share a snapshot.
            key = work_tree(repo), operation, moves
            if key not in kept:
                # A ref name for each, so that no snapshot of the call overwrites another one: the
                # worktrees of a repository share its refs, and a dropped stash would be lost.
                name = f"{stamp}-{len(kept)}"
                kept[key] = snapshot(repo, operation, name, moves, command)
            # A directory that the call makes has nothing to lose.
            if kept[key] and not (fresh and kept[key][0]):
                problems.append(kept[key])
        # git loses nothing where it finds no work tree, so that is only worth asking about when it
        # is so in every place: then the hook may look in the wrong ones.
        if len(problems) < len(repos) or not all(nowhere for nowhere, _ in problems):
            problems = [problem for problem in problems if not problem[0]]
        for _, reason in problems if runs else []:
            decisions.ask(reason)
    if decisions.clouds:
        reliable = whole and read_reliably(shell.parser, command)
        settle_cloud(decisions, command, targets.get("values", []), reliable)


def main():
    decisions = Decisions()
    signal.signal(signal.SIGALRM, timeout)
    signal.setitimer(
        signal.ITIMER_REAL,
        max(0.001, STARTED + TOTAL_SECONDS - time.monotonic()),
        TIMER_REPEAT,
    )
    try:
        raw = sys.stdin.buffer.read(MAX_BYTES + 1)
        payload = json.loads(raw) if len(raw) <= MAX_BYTES else None
        analyse(payload, decisions)
    except TimeoutError:
        signal.setitimer(signal.ITIMER_REAL, 0)
        decisions.ask("agent-guard ran out of time checking this call")
    # Any unexpected failure asks rather than crashing, which onFailure would turn into
    # a block of every Bash call.
    except Exception as error:  # noqa: BLE001
        decisions.ask(f"agent-guard could not check this call ({type(error).__name__})")
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
    if decisions.denies:
        emit("deny", decisions.denies)
    elif decisions.asks:
        emit("ask", decisions.asks)
    return 0


if __name__ == "__main__":
    sys.exit(main())
