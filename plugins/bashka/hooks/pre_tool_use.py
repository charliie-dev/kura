"""Bounded, side-effect-free classification of visible network-to-shell forms.

Threat model: an honest agent that drifts (pipes a test into tail, writes under /tmp), not an
adversary. The classification is of shell text parsed by tree-sitter-bash; it does not promise
complete shell semantics, and it also stops text that only talks about a command. Under Claude
Code (not in auto mode, not for a Monitor command, not for other agents) two rewrites replace a
deny or a quirk, never an approval: the hook returns no `allow`, and the rewritten call goes
through the normal permission flow. Only the command field changes, and every rewritten text is
classified again.
- A bare recursive `grep` this shell runs becomes `command grep`; it is never denied. Not edited:
  heredoc bodies, strings, code for another shell or `eval`, `a | time grep`, an external `time`,
  a command that defines a `grep` function.
- `set -o pipefail; ` is put in front when hidden exit statuses are the only issue, no code this
  does not see runs at the top level (UNSEEN_CODE), pipefail is not turned off, the first stage is
  the check itself, and either every pipeline is a check followed only by `tail` stages, or the
  command has one two-stage pipeline (a check and another pager) that is the last thing it does.
  Everything else keeps the deny. Without `set -e` the prefix does not make a failing check stop
  later statements.

Surface:
- Locked: this file, its tests and plugin.toml (kura repository).
- Editable: the Bash `tool_input.command`; a rewrite changes only that field.
- Append-only: none (no state or log).
- Human-controlled: plugin install and enable, the sandbox setting, the signing agent.
Lifecycle: bootstrap by installing the plugin and `--setup-pydeps`; update by a kura PR and a
plugin update; recovery by disabling the plugin (the guard fails closed while pydeps are missing).

Bypasses and where they stop:
| Bypass | Stopped by |
| pipefail turned off, or `eval`, `source`, `trap` in the command | no prefix: the deny stays |
| a pager other than `tail` whose status something reads, a guard or loop before the pipe | outside both lists: the deny stays |
| other issue in the same command (`; echo`, `|| true`, nested `bash -c`) | the rewritten text is classified again |
| a heredoc the parser and the shell end at different lines (`<<EOF;`, a body ending in `$`) | `verify_heredocs` line scan: HEREDOC_MISMATCH deny |
| `time git commit --no-gpg-sign`, `time curl …` piped into a shell | `time` is unwrapped like env and sudo |
| a second hook also rewriting the command | out of this hook's reach: the last finisher wins, so only one hook may rewrite |
| a project settings file or a `cd` hiding the sandbox setting | settings are searched from CLAUDE_PROJECT_DIR and the payload cwd up to the repository root (first `.git`), the worktree's main checkout and the managed files; any file enabling counts, no project file can turn the rules off; `--settings`, MDM and server-managed settings are invisible |
| a line the parser joins to the command or redirect before it | `JOINED_LINES` deny (command, declaration, unset, file redirect) |
"""

import time

STARTED = time.monotonic()

import glob
import itertools
import json
import os
import re
import shlex
import signal
import sys
from dataclasses import dataclass

# The fixed installer entry named in the deny message, resolved from this file, never from CWD.
ENTRY = os.path.join(
    os.path.dirname(os.path.dirname(os.path.realpath(__file__))), "bin", "agent-run"
)
MAX_BYTES = 1024 * 1024
MAX_NODES = 50_000
MAX_DEPTH = 32
MAX_PARSES = 8
PARSER_SECONDS = 2.0
TOTAL_SECONDS = 3.0
SHELLS = {"bash", "sh", "dash", "zsh", "ksh"}
SINKS = SHELLS | {"source", ".", "eval", "bashka"}
FETCHERS = {"curl", "wget"}
# Claude Code sandbox: only $TMPDIR (/tmp/claude-<uid>/...) is writable under /tmp,
# Apple /usr/bin/diff cannot open /dev/fd/N there (GNU diff from PATH can), and nothing
# can write to /dev/fd/N.
APPLE_DIFF = "/usr/bin/diff"
TMP_ROOTS = ("/tmp", "/private/tmp")
TMP_ALLOWED = ("/tmp/claude", "/private/tmp/claude")
WRITE_REDIRECTS = {">", ">>", "&>", "&>>", ">|", "<>", ">&"}
TMP_ANY_ARGUMENT = {"mktemp", "mkdir", "touch", "tee"}
TMP_LAST_ARGUMENT = {"cp", "mv", "install", "ln"}
# sandbox.excludedCommands only matches a whole, plain `git <subcommand> ...` call
# (trailing-* prefix patterns); pipes, lists, heredocs and wrappers keep it sandboxed.
GIT_SPLIT = {"push", "fetch", "pull", "ls-remote", "clone"}
GIT_OPTION_OPERANDS = {"-C", "-c", "--git-dir", "--work-tree", "--namespace"}
# Commands that run code in this shell which may hold pipelines of its own, and the grammar words
# that show up as a command name when the parser misreads `! { …; }` or `time for …; do …; done`.
UNSEEN_CODE = {"eval", "source", ".", "trap", "builtin", "alias"} | set(
    "! { } if then elif else fi for while until do done select function".split()
)
# What the parser reads as plain words behind a reserved `time` or `!`.
OPENERS = set(b"{ if for while until select function".split())
# What the parser rightly puts under a heredoc; anything else is the rest of the command's line.
HEREDOC_PARTS = set(
    "file_descriptor << <<- heredoc_start heredoc_body heredoc_end "
    "file_redirect herestring_redirect comment".split()
)
# Words that may span lines: a newline in them does not end the command's line.
MULTILINE = set(
    "string raw_string ansi_c_string expansion arithmetic_expansion command_substitution "
    "process_substitution".split()
)
# Commits and tags must stay signed; a signing failure is reported, never bypassed.
GIT_SIGN_KEYS = {"commit.gpgsign", "tag.gpgsign"}
GIT_FALSE = {"false", "no", "off", "0", ""}
GIT_NO_SIGN_FLAGS = {"--no-gpg-sign", "--no-sign"}
GIT_CONFIG_UNSET = {"--unset", "--unset-all", "unset"}
# Claude Code's Bash tool replaces a bare `grep` with an ugrep shim that passes --ignore-files and
# silently skips files in a recursive search; `command grep` reaches the real grep.
RECURSIVE_FLAG = re.compile(
    r"^(?:-[A-Za-z0-9]*[rR][A-Za-z0-9]*|--recursive|--dereference-recursive)$"
)
SIGNING_AGENT = "gui/$(id -u)/org.nix-community.home.ssh-signing-agent"
PARSE_FAILURE = "shell syntax could not be parsed completely"
# tree-sitter-bash 0.25.1 can drop the newline after a pipeline of three or more stages and read
# the next line as more arguments of the last stage, without an error node: that line's command
# (`… | sort | head\ngit commit …`) is then hidden from every rule here and in agent-guard. It also
# drops the newline after a command when the next line starts with a backslash (`ls\n\git …`); the
# newline is then part of that line's first word.
JOINED_LINES = "the parser read two lines as one command"
JOINED_HINT = (
    "End the line before the joined one with `;` (the parser can lose the newline after a "
    "pipeline, or before a line that starts with a backslash) and resend."
)
# The parser and the shell can end a here-document at different lines (a delimiter word glued to
# `;`, a body ending in `$`, a delimiter-like line): the text after the parser's end is then a
# command no rule sees, or data an edit would change. Every heredoc is checked line by line.
HEREDOC_MISMATCH = "the parser and the shell would end a here-document at different lines"
HEREDOC_HINT = (
    "Put the next command on its own line after the terminator line (which holds only the "
    "delimiter; with <<- only leading tabs before it), and quote the delimiter (<<'EOF') when "
    "the text holds $ or backticks."
)
# Checks whose exit status the agent reads as pass/fail. Piping one into a pager without
# pipefail, ending the script with an output command after it, or appending `|| true`
# makes the call report success when the check failed. A loop body's or if/case branch's
# last command carries its check out (`for …; do pytest; done | tail`); an if or while
# condition does not. `bash -o pipefail -c '…'` (also -eo/-euo) starts that code with
# pipefail on; an outer `set -o pipefail` does not reach a child `bash -c`.
CHECKS = {
    "pytest",
    "py.test",
    "vitest",
    "jest",
    "bats",
    "tsc",
    "eslint",
    "prettier",
    "stylelint",
    "biome",
    "ruff",
    "mypy",
    "pyright",
    "basedpyright",
    "ty",
    "shellcheck",
    "golangci-lint",
    "make",
}
TESTS = {"pytest", "py.test", "vitest", "jest", "bats"}
# Tool -> subcommands that run a check; "test" entries also count as tests.
CHECK_SUBCOMMANDS = {
    "cargo": {"test", "nextest", "build", "check", "clippy"},
    "go": {"test", "build", "vet"},
    "deno": {"test", "check", "lint"},
    "nix": {"build"},
    "home-manager": {"build", "switch"},
    "darwin-rebuild": {"build", "switch", "check"},
    "hk": {"check", "fix", "run", "test"},
    "mise": {"run", "r", "test"},
    "playwright": {"test"},
}
PACKAGE_MANAGERS = {"npm", "pnpm", "yarn", "bun", "aube"}
PACKAGE_SCRIPTS = {"test", "lint", "check", "build", "typecheck"}
PYTHONS = {"python", "python3"}
PYTHON_MODULES = {"pytest": True, "unittest": True, "mypy": False, "ruff": False}
# Launchers whose next non-option word is the real command; RUNNERS need `run` first.
LAUNCHERS = {"time", "timeout", "npx", "bunx", "pnpx", "aubx"}
RUNNERS = {"uv", "poetry", "pipenv"}
TIME_OPTION = re.compile(r"-(?:[plhavq]+|[plhavq]*[of](.*))", re.DOTALL)
PAGERS = {"tail", "head", "grep", "rg"}
# The arguments of a tail that reads all of its input and no file: counts only.
TAIL_COUNTS = re.compile(
    r"(?:(?:-[nc] ?[+-]?[1-9]\d*|-[1-9]\d*|--(?:lines|bytes)[= ][+-]?[1-9]\d*)(?: |$))*"
)
MASKERS = {"echo", "printf", "true", ":", "pwd", "date", "cat", "ls"}
OPTION_COMMANDS = {"set", "setopt", "unsetopt", "shopt"}
# Text that reads or changes the option (or exports it): with `set -o pipefail;` in front it would
# do something else. Commands that list the options are found by lists_options.
OPTION_STATE = re.compile(rb"pipe_?fail|shellopts", re.IGNORECASE)
# Reading these after a pipeline reports every stage, as pipefail does.
PIPE_STATUS = {"PIPESTATUS", "pipestatus"}
# tree-sitter-bash 0.25.1 (grammar) rejects these valid forms; most refused transcript commands
# were one of them, and the installer text alone gave the agent no way forward.
PARSE_HINT = (
    "The parser rejects some valid Bash: write redirects before a heredoc "
    "(cmd 2>&1 <<'EOF' | head, not cmd <<'EOF' 2>&1 | head), quote a bare == "
    "(echo '=='), start only one heredoc per line, and keep parentheses out of ${var:+...} "
    "words; or save a long "
    "script with the Write tool and run that file. If the command itself is "
    "malformed (unbalanced quotes, backticks inside double quotes), fix it instead."
)


class Deny(Exception):
    pass


# Deny reasons for visible network-to-shell installers: only these point at the agent-run entry.
INSTALLER_REASONS = frozenset(
    {
        "downloaded content is passed directly to a shell or raw Bashka",
        "a visible network pipeline feeds a shell or raw Bashka",
        "downloaded content is redirected into a shell",
        "downloaded content is inserted into shell stdin",
    }
)


class Budget:
    def __init__(self, started=STARTED):
        self.total_due = started + TOTAL_SECONDS
        self.work_due = None
        self.bytes = 0
        self.nodes = 0
        self.parses = 0

    def check(self):
        now = time.monotonic()
        if now >= self.total_due or (
            self.work_due is not None and now >= self.work_due
        ):
            raise Deny("analysis deadline exceeded")

    def source(self, source, nested):
        self.check()
        self.bytes += len(source)
        self.parses += int(nested)
        if self.bytes > MAX_BYTES or self.parses > MAX_PARSES:
            raise Deny("cumulative source or nested parse limit exceeded")
        if self.work_due is None:
            self.work_due = min(self.total_due, time.monotonic() + PARSER_SECONDS)

    def node(self, depth):
        self.check()
        self.nodes += 1
        if self.nodes > MAX_NODES or depth > MAX_DEPTH:
            raise Deny("AST node or depth limit exceeded")

    def progress(self, _offset, _has_error):
        return time.monotonic() >= min(self.total_due, self.work_due)


@dataclass
class Info:
    network: bool = False
    sink: bool = False
    literal: str | None = None
    # The text of a number. It is no literal: the value in `nix -j 8 build` would pass for the
    # subcommand.
    number: str | None = None
    static_unknown: bool = False
    # Set on a command (and copied to a redirected statement around it).
    check: str | None = None
    test: bool = False
    pager: str | None = None
    drains: bool = False  # a tail that reads all of its input and no file
    masker: bool = False
    noop: bool = False
    errexit: bool | None = None  # what a `set` leaves it at, None when it says nothing
    shellopt: bool = False  # set, setopt or shopt
    # Anywhere below: reads $? or PIPESTATUS.
    reads_status: bool = False


def static_word(kind, text, children):
    if kind == "raw_string":
        return text[1:-1]
    if kind in {"command_name", "concatenation", "string", "herestring_redirect"}:
        values = [info.literal for _, info in children]
        return "".join(values) if all(v is not None for v in values) else None
    if kind == "string_content":
        # Double quotes remove backslashes only before these shell characters.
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
    if kind != "word":
        return None
    try:
        parts = shlex.split(text.replace("\\\n", ""), comments=False)
        return parts[0] if len(parts) == 1 else None
    except ValueError:
        return None


def ends_heredoc_line(node, row):
    """Whether the line `row` starts a here-document around the node, so that the next line is
    its data."""
    while node is not None and node.type != "heredoc_redirect":
        node = node.parent
    return node is not None and any(
        c.type == "heredoc_start" and c.start_point[0] == row for c in node.children
    )


def shared_tmp(value):
    """A static path under /tmp that is not the sandbox's own $TMPDIR tree."""
    if value is None:
        return False
    path = value.split("=", 1)[-1]
    return any(
        path == root or path.startswith(root + "/") for root in TMP_ROOTS
    ) and not path.startswith(TMP_ALLOWED)


def git_unsigned(operands):
    """How static `git` operands turn commit or tag signing off, if they do."""
    index = 0
    while index < len(operands):
        value = operands[index]
        if value is None or not value.startswith("-"):
            break
        if value == "-c" and index + 1 < len(operands) and operands[index + 1]:
            key, equals, setting = operands[index + 1].partition("=")
            if key.lower() in GIT_SIGN_KEYS and equals and setting.lower() in GIT_FALSE:
                return f"-c {key}={setting}"
        index += 2 if value in GIT_OPTION_OPERANDS else 1
    rest = [w for w in operands[index:] if w is not None]
    if flag := next((w for w in rest[1:] if w in GIT_NO_SIGN_FLAGS), None):
        return flag
    if (
        rest[:1] == ["config"]
        and any(w.lower() in GIT_SIGN_KEYS for w in rest)
        and any(w in GIT_CONFIG_UNSET or w.lower() in GIT_FALSE for w in rest[1:])
    ):
        return "git config turning signing off"
    return None


def git_split_op(operands):
    """The excludedCommands-listed git operation in `git` operands, if static."""
    index = 0
    while index < len(operands):
        value = operands[index]
        if value is None or not value.startswith("-"):
            break
        index += 2 if value in GIT_OPTION_OPERANDS else 1
    if index >= len(operands) or operands[index] is None:
        return None
    sub, rest = operands[index], [w for w in operands[index + 1 :] if w is not None]
    if sub in GIT_SPLIT:
        return sub
    if sub in {"worktree", "remote"} and rest[:1] == [
        {"worktree": "add", "remote": "set-url"}[sub]
    ]:
        return f"{sub} {rest[0]}"
    if sub == "branch" and any(w.startswith("--set-upstream-to") for w in rest):
        return "branch --set-upstream-to"
    if (
        sub == "tag"
        and any(not w.startswith("-") for w in rest)
        and not {"-l", "--list"} & set(rest)
    ):
        return "tag"
    return None


def executable(words):
    """Unwrap only known execution prefixes; unknown dynamic prefixes stay out of scope."""
    index = 0
    while index < len(words):
        value = words[index]
        if value is None:
            return None, index + 1
        name = value.rsplit("/", 1)[-1]
        index += 1
        if name not in {"env", "command", "sudo", "time"}:
            return name, index
        if name == "time":
            end = time_end(words, index)
            if end is None:
                # An option not understood: classify as `time` itself, as before.
                return name, index
            index = end
            continue
        index = prefix_end(name, words, index)
    return None, index


def time_end(words, index):
    """Where the command behind `time` starts, or None at an option this does not know:
    -p -l -h -a -v -q, -o/-f with a value (also clustered or attached), GNU time's long ones, and
    NAME=value words."""
    while index < len(words):
        value = words[index]
        if value is None:
            return None
        if value == "--":
            return index + 1
        if value in {"--output", "--format"}:
            index += 2
        elif value.startswith("--"):
            index += 1
        elif value.startswith("-"):
            option = TIME_OPTION.fullmatch(value)
            if option is None:
                return None
            index += 2 if option[1] == "" else 1
        elif "=" in value:
            index += 1  # NAME=value, as env takes it
        else:
            return index
    return index


def prefix_end(name, words, index):
    flags = {
        "env": {"-i", "--ignore-environment", "-0", "--null"},
        "command": {"-p"},
        "sudo": {
            "-n",
            "-E",
            "-H",
            "-S",
            "-k",
            "-b",
            "--non-interactive",
            "--preserve-env",
        },
    }
    operands = {
        "env": {"-u", "--unset", "-C", "--chdir"},
        "command": set(),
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
    }
    while index < len(words):
        value = words[index]
        if value is None:
            return len(words)
        if value == "--":
            return index + 1
        if value in flags[name] or ("=" in value and not value.startswith("-")):
            index += 1
        elif value in operands[name]:
            index += 2
        elif (
            value.startswith("--")
            and value.split("=", 1)[0] in operands[name]
            and "=" in value
        ):
            index += 1
        elif value.startswith("-"):
            return len(words)
        else:
            return index
    return index


def launched(name, operands):
    """The words a launcher runs (`time`, `npx`, `uv run`, `pnpm exec`, `mise exec --`),
    or None when name is not a launcher. Option values are not skipped."""
    if name in LAUNCHERS:
        rest = operands
    elif (name in RUNNERS and operands[:1] == ["run"]) or (
        name in PACKAGE_MANAGERS and operands[:1] in (["exec"], ["dlx"], ["x"])
    ):
        rest = operands[1:]
    elif name == "mise" and operands[:1] in (["exec"], ["x"]) and "--" in operands:
        rest = operands[operands.index("--") + 1 :]
    else:
        return None
    rest = [w for w in rest if w is None or not w.startswith("-")]
    return rest[1:] if name == "timeout" else rest


def check_kind(name, operands):
    """(label, is_test) when static words run a test, lint, type-check or build."""
    for _ in range(4):
        rest = launched(name, operands)
        if rest is None:
            break
        if not rest or rest[0] is None:
            return None
        name, operands = rest[0].rsplit("/", 1)[-1], rest[1:]
    words = [w for w in operands if w is not None and not w.startswith("-")]
    first = words[0] if words else None
    if name in CHECKS:
        return name, name in TESTS
    if name == "nix" and words[:2] == ["flake", "check"]:
        return "nix flake check", False
    if name in CHECK_SUBCOMMANDS and first in CHECK_SUBCOMMANDS[name]:
        return f"{name} {first}", first in {"test", "nextest"} and name != "mise"
    if name in PACKAGE_MANAGERS:
        script = words[1] if first == "run" and len(words) > 1 else first
        base = script.split(":", 1)[0] if script else None
        if base in PACKAGE_SCRIPTS:
            return f"{name} {script}", base == "test"
    if name in PYTHONS:
        module = next(
            (operands[i + 1] for i, w in enumerate(operands[:-1]) if w == "-m"), None
        )
        if module in PYTHON_MODULES:
            return f"{name} -m {module}", PYTHON_MODULES[module]
    return None


def time_is_reserved(node):
    """Whether the `time` starting this command is the shell's reserved word: unquoted, no
    assignment before it, first in the pipeline's first stage."""
    first = node.children[0] if node.children else None
    if (
        first is None
        or first.type != "command_name"
        or first.end_byte - first.start_byte != 4
    ):
        return False
    unit, parent = node, node.parent
    if (
        parent is not None
        and parent.type == "redirected_statement"
        and parent.child_by_field_name("body") == node
    ):
        unit, parent = parent, parent.parent
    return not (
        parent is not None and parent.type == "pipeline" and parent.named_children[0] != unit
    )


def bare_recursive_grep(words):
    """Whether these words are a `grep` call that carries a recursive flag."""
    return words[:1] == ["grep"] and any(
        w is not None and RECURSIVE_FLAG.match(w)
        for w in itertools.takewhile(lambda w: w != "--", words[1:])
    )


def shell_code(arguments):
    index = 0
    command_mode = False
    short_options = False
    while index < len(arguments):
        value = arguments[index].literal
        if arguments[index].static_unknown:
            raise Deny("unsupported static quoting in shell options or code")
        if value in {"--", "-", "+"}:
            index += 1
            break
        if value is None or not value.startswith(("-", "+")):
            break
        if value.startswith("--"):
            if short_options:
                raise Deny("unsupported long shell option after short options")
            index += shell_long_option_size(value)
            continue
        flags = value[1:]
        if not set(flags) <= set("abcefhiklmnoprstuvxBCEHDOPT"):
            raise Deny("unsupported shell option while locating command text")
        short_options = True
        # Bash keeps scanning options after either -c or +c.
        command_mode |= "c" in flags
        index += 1 + sum(flag in {"o", "O"} for flag in flags)
    return arguments[index] if command_mode and index < len(arguments) else Info()


def shell_pipefail(arguments):
    """Whether a shell's own options turn pipefail on for its -c code: `bash -o pipefail`,
    `-eo pipefail`, `-euo pipefail`; a later `+o pipefail` turns it off again. Scans the
    options shell_code reads, so a word after the code is never an option."""
    index, on = 0, False
    while index < len(arguments):
        value = arguments[index].literal
        if value is None or value in {"--", "-", "+"}:
            break
        if not value.startswith(("-", "+")):
            break
        if value.startswith("--"):
            index += shell_long_option_size(value)
            continue
        index += 1
        for flag in value[1:]:
            if flag not in "oO":
                continue
            option = arguments[index].literal if index < len(arguments) else None
            index += 1
            if flag == "o" and option == "pipefail":
                on = value.startswith("-")
    return on


def shell_long_option_size(value):
    if value in {"--rcfile", "--init-file"}:
        return 2
    if value in {
        "--debugger",
        "--dump-po-strings",
        "--dump-strings",
        "--help",
        "--login",
        "--noediting",
        "--noprofile",
        "--norc",
        "--posix",
        "--pretty-print",
        "--restricted",
        "--verbose",
        "--version",
    }:
        return 1
    raise Deny("unsupported long shell option while locating command text")


@dataclass
class Heredoc:
    word: bytes  # the delimiter word as written
    dash: bool
    start: tuple  # byte range of the word
    row: int
    end_row: int | None  # where the parser ended it
    body: tuple  # byte range of the parser's body
    quoted: bool  # any quoting character in the word
    operator: int  # where the redirect starts
    first: int  # the line its data starts on
    rest: bool  # whether more than redirects follow on its line


def heredoc_delimiter(word):
    """The delimiter the shell uses (quotes removed), or None when the word is not a plain word:
    an operator or a blank glued to it (`EOF;`) means the parser read a different word."""
    plain = re.sub(rb"""'[^']*'|"[^"]*"|\\.""", b"", word)
    if not word or re.search(rb"""[\s;&|<>()`$'"\\]""", plain):
        return None
    out, index = bytearray(), 0
    while index < len(word):
        char = word[index : index + 1]
        if char in (b"'", b'"'):
            close = word.index(char, index + 1)
            out += word[index + 1 : close]
            index = close + 1
        elif char == b"\\":
            out += word[index + 1 : index + 2]
            index += 2
        else:
            out += char
            index += 1
    return bytes(out)


def in_word(node, at):
    """Whether the byte `at` is in a string, an expansion, a substitution or `((…))` below the
    node."""
    holder = node.descendant_for_byte_range(at, at + 1)
    while holder is not None and holder != node:
        if holder.type in MULTILINE or holder.child_count and holder.children[0].type == "((":
            return True
        holder = holder.parent
    return False


def first_data_row(node, source):
    """The line a heredoc's data starts on, by newlines, since the parser can take the first line of
    data for words of the command. A newline in a word does not end the command's line, nor does one
    behind a backslash that is in no token."""
    start = next(c for c in node.children if c.type == "heredoc_start")
    row, end = start.start_point[0] + 1, source.index(b"\n", start.end_byte)
    while in_word(node, end) or (
        source[end - 1 : end] == b"\\" and node.descendant_for_byte_range(end - 1, end).child_count
    ):
        row, end = row + 1, source.index(b"\n", end + 1)
    return row


def last_token(root, source, end):
    """The last token before the byte `end` that is no comment."""
    while True:
        end = len(source[:end].rstrip())
        token = root.descendant_for_byte_range(end - 1, end)
        if token.type == "comment":
            end = token.start_byte
        elif token.child_count:
            end -= 1  # the backslash of a continued line is in no token
        else:
            return token


def verify_heredocs(records, source):
    """Find each here-document's terminator by scanning lines (the shell's rule: a line that is
    exactly the delimiter, leading tabs allowed with <<-) and require the parser to agree.
    Returns (record, terminator row) pairs."""
    lines = source.split(b"\n")
    ends = []  # (record, terminator line)
    for record in sorted(records, key=lambda r: r.start):
        delimiter = heredoc_delimiter(record.word)
        if delimiter is None:
            raise Deny(HEREDOC_MISMATCH)
        # A heredoc written inside another one's body (in $(...)) scans on its own.
        floor = max(
            (
                end + 1
                for other, end in ends
                if not (other.body[0] <= record.start[0] < other.body[1])
            ),
            default=0,
        )
        # The text of the lines before that a trailing backslash joins to this one, if any.
        terminator, joined = None, None
        for row in range(max(record.row + 1, floor), len(lines)):
            line = lines[row]
            whole = (joined or b"") + line
            if delimiter in (
                (line.lstrip(b"\t"), whole.lstrip(b"\t")) if record.dash else (line, whole)
            ):
                # Shells disagree about a delimiter that a line is joined to.
                terminator = row if joined is None else None
                break
            continued = not record.quoted and (len(line) - len(line.rstrip(b"\\"))) % 2
            joined = whole[:-1] if continued else None
        if terminator is None or record.end_row != terminator:
            raise Deny(HEREDOC_MISMATCH)
        ends.append((record, terminator))
    return ends


class Classifier:
    def __init__(self, parser, budget, sandbox=True):
        self.parser = parser
        self.budget = budget
        # Whether the forms that fail only inside the Claude Code sandbox are policy issues.
        self.sandbox = sandbox
        self.sandbox_issues = []
        # Byte edits (start, end, text) of the top-level source: each bare recursive grep.
        self.rewrites = []
        self.defines_grep = False
        # Whether code this does not see (UNSEEN_CODE) runs at the top level.
        self.unseen_code = False
        # The top-level pipelines (node, stage infos) of every reading, for the pipefail prefix.
        self.pipelines = []
        # One list per source being parsed: heredoc records, and the byte ranges of each `time`
        # and `!` that hides a compound command from the parser.
        self.heredoc_records = []
        self.hidden = []
        self.git_ops = []
        self.nesting = 0
        # One entry per source being parsed: whether pipefail is on or PIPESTATUS is read, and
        # whether PIPESTATUS is read.
        self.pipefail = []
        self.reads_stages = []

    def sandbox_issue(self, issue):
        if issue not in self.sandbox_issues:
            self.sandbox_issues.append(issue)

    def sandbox_rule(self, issue):
        """An issue that exists only because the form fails inside the Claude Code sandbox."""
        if self.sandbox:
            self.sandbox_issue(issue)

    def check_git(self, root):
        """Listed git operations must be the whole command to match excludedCommands."""
        if not self.git_ops:
            return
        standalone = False
        if len(self.git_ops) == 1 and len(root.named_children) == 1:
            node, _, nesting, plain = self.git_ops[0]
            body = statement = root.named_children[0]
            if statement.type == "redirected_statement":
                body = statement.child_by_field_name("body")
                if any(
                    child.type != "file_redirect"
                    for child in statement.named_children
                    if child != body
                ):
                    body = None
            standalone = nesting == 0 and plain and body == node
        if not standalone:
            for _, op, _, _ in self.git_ops:
                self.sandbox_rule(f"git {op} inside a compound or wrapped command")

    def parse(self, source, nested=False, pipefail=False):
        self.budget.source(source, nested)
        return self.judge(source, nested, pipefail)

    def judge(self, source, nested, pipefail, reads_stages=False):
        def read(offset, _point):
            self.budget.check()
            return source[offset : offset + 4096]

        tree = self.parser.parse(read, progress_callback=self.budget.progress)
        self.budget.check()
        if tree is None or tree.root_node.has_error:
            raise Deny(PARSE_FAILURE)
        # `set -o pipefail` turns it on when its command is visited, in source order;
        # `bash -o pipefail -c code` starts the code with it on.
        self.reads_stages.append(reads_stages or reads_pipe_status(tree.root_node, source))
        self.pipefail.append(pipefail or self.reads_stages[-1])
        self.heredoc_records.append([])
        self.hidden.append([])
        known, budget = len(self.sandbox_issues), self.budget
        spent = budget.bytes, budget.nodes, budget.parses
        try:
            info = self.visit(tree.root_node, source, 0)
        finally:
            self.pipefail.pop()
            reads_stages = self.reads_stages.pop()
            records = self.heredoc_records.pop()
            hidden = self.hidden.pop()
        heredocs = verify_heredocs(records, source)
        if not nested:
            # Each reading on its own: one that is read twice is still one command.
            self.check_git(tree.root_node)
            self.git_ops = []
        lengths = (len(line) + 1 for line in source.split(b"\n"))
        starts = list(itertools.accumulate(lengths, initial=0))
        # The parser reads the words behind `time {` as plain ones and hangs what follows a heredoc on
        # its line under the heredoc. Without the two it reads the rest right, so that is judged as
        # well, with blanks in their place: every offset stays.
        text = bytearray(source)
        if hidden:
            del self.sandbox_issues[known:]  # found again below unless the misreading made them
            for start, end in hidden:
                text[start:end] = b" " * (end - start)
        else:
            rest = [(r, starts[r.first], starts[end + 1]) for r, end in heredocs if r.rest]
            for (r, first, end), after in itertools.zip_longest(rest, rest[1:]):
                if after and after[0].operator < end:
                    continue  # its data holds the next one, which is judged first
                last = last_token(tree.root_node, source, first)
                # Behind three stages the parser loses a newline, but no `;`.
                stop = b" " if last.type in {"|", "|&", "||", "&&"} else b";"
                text[r.operator : r.start[1]] = b" " * (r.start[1] - r.operator)
                text[last.end_byte : end] = stop.ljust(end - last.end_byte)
        if text != source:
            if not nested:
                self.rewrites = []
            # The limits are for one reading; the deadline is for all.
            budget.bytes, budget.nodes, budget.parses = spent
            # What the data did, now that it is blank, still counts.
            again = self.judge(bytes(text), nested, pipefail, reads_stages)
            again.network |= info.network
            return again
        if not nested:
            self.settle_rewrites(heredocs, starts)
        return info

    def misread(self, node, source):
        """Note a reserved `time` or `!` in front of a compound command."""
        # The parser takes `{ {` for one word.
        words = [
            (source[c.start_byte : c.end_byte].split() or [b""])[0] for c in node.children[:3]
        ]
        if words[0] == b"time":
            size = 2 if words[1:2] == [b"-p"] else 1
            if words[size : size + 1] and words[size] in OPENERS | {b"!"}:
                self.hidden[-1].append((node.start_byte, node.children[size - 1].end_byte))
        elif words[0] in OPENERS and node.parent.type == "negated_command":
            self.hidden[-1].append((node.parent.start_byte, node.parent.start_byte + 1))

    def settle_rewrites(self, heredocs, starts):
        """A function named grep makes a bare grep that function, and unseen code may define one:
        leave it.
        Heredoc data is never edited: nothing on the lines between a heredoc and its terminator
        is, whatever the parser made of them."""
        if self.defines_grep or self.unseen_code:
            self.rewrites = []
            return
        self.rewrites = [
            edit
            for edit in self.rewrites
            if not any(starts[r.row + 1] <= edit[0] < starts[end] for r, end in heredocs)
        ]

    def prefix_allowed(self):
        """Whether `set -o pipefail;` only makes a check's failure visible: no unseen code, the
        check itself as the first stage, later stages that read the pipe, and either every pipeline is
        a check followed only by `tail` stages that take counts and no file (they read everything
        and return 0, so the status becomes the check's), or the command has exactly one pipeline,
        of two stages, that is the last thing it does (a pager that stops early then shows as 141
        or 120)."""
        if self.unseen_code:
            return False
        if not all(
            lone_command(node.children[0]) and not reads_elsewhere(node)
            for node, _ in self.pipelines
        ):
            return False
        if all(
            stages[0].check and all(i.drains for i in stages[1:])
            for _, stages in self.pipelines
        ):
            return True
        if len({node.byte_range for node, _ in self.pipelines}) == 1:
            node, stages = self.pipelines[-1]
            reads = stages[-1].drains or stages[-1].pager != "tail"
            return len(stages) == 2 and reads and last_thing(node)
        return False

    def visit(self, node, source, depth):
        self.budget.node(depth)
        pipefail = self.pipefail[-1]
        children = [
            (child, self.visit(child, source, depth + 1)) for child in node.children
        ]
        if node.type in {"subshell", "command_substitution", "process_substitution"}:
            # What a child shell sets does not reach this one.
            self.pipefail[-1] = pipefail
        named = [(child, info) for child, info in children if child.is_named]
        text = source[node.start_byte : node.end_byte].decode("utf-8")
        info = Info(
            network=any(i.network for _, i in named),
            static_unknown=node.type == "ansi_c_string"
            or any(i.static_unknown for _, i in named),
            reads_status=(node.type == "special_variable_name" and text == "?")
            or (node.type == "variable_name" and text == "PIPESTATUS")
            or any(i.reads_status for _, i in named),
        )
        info.literal = static_word(node.type, text, named)
        info.number = text if node.type == "number" else None
        if node.type in {"program", "compound_statement", "subshell", "do_group"}:
            self.sequence(named)
        if node.type == "list":
            self.or_true(node, named)
        if node.type in {
            "compound_statement",
            "subshell",
            "list",
            "do_group",
            "elif_clause",
            "else_clause",
            "case_item",
        }:
            # A group, subshell, && / || list, loop body or branch ends with its last
            # command's status.
            last = next((i for c, i in reversed(named) if c.type != "comment"), None)
            if last is not None:
                info.check, info.test = last.check, last.test
        if node.type in {"for_statement", "c_style_for_statement", "while_statement"}:
            # A loop ends with its body's last status; a while condition is consumed.
            body = node.child_by_field_name("body")
            inner = next((i for c, i in named if c == body), None)
            if inner is not None:
                info.check, info.test = inner.check, inner.test
        if node.type in {"if_statement", "case_statement"}:
            # Any branch may be the one that runs; an if condition is consumed.
            carrier = next(
                (i for i in branch_lasts(node, named) if i.check is not None), None
            )
            if carrier is not None:
                info.check, info.test = carrier.check, carrier.test
        if node.type == "process_substitution" and text.startswith(">("):
            self.sandbox_rule("output process substitution >(...)")
        if node.type == "file_redirect":
            operator = next((c.type for c in node.children if not c.is_named), None)
            if operator in WRITE_REDIRECTS and any(
                shared_tmp(i.literal) for c, i in named if c.type != "file_descriptor"
            ):
                self.sandbox_rule("a redirect that writes under /tmp")
        if node.type in {
            "command",
            "declaration_command",
            "unset_command",
            "file_redirect",
        }:
            # A simple command never holds a bare newline between two of its words. After
            # `A=1 B=2` the parser reads on into the next line, but still names its command, and
            # after a here-document's own line it reads on into the data.
            if any(
                (
                    source[b.start_byte : b.start_byte + 1] == b"\n"
                    or b"\n" in source[a.end_byte : b.start_byte].replace(b"\\\n", b"")
                    and not (node.type == "command" and a.type == "variable_assignment")
                )
                and not ends_heredoc_line(node, a.end_point[0])
                for a, b in itertools.pairwise(node.children)
            ):
                raise Deny(JOINED_LINES)
        if node.type == "function_definition":
            defined = {source[c.start_byte : c.end_byte] for c in node.children[:2]}
            self.defines_grep |= b"grep" in defined
            self.unseen_code |= b"tail" in defined and not self.nesting
        if node.type == "heredoc_redirect":
            self.heredoc_redirect(node, source)
        if node.type == "command":
            self.misread(node, source)
            return self.command(node, named, info)
        if node.type == "pipeline":
            self.pipeline(named)
            self.masked_pipeline(named)
            # The last stage's status, or with pipefail any stage's.
            stages = [i for _, i in named]
            if self.nesting == 0 and stages:
                self.pipelines.append((node, stages))
            carrier = stages[-1] if stages and stages[-1].check else None
            if carrier is None and self.pipefail[-1]:
                carrier = next((i for i in stages if i.check), None)
            if carrier is not None:
                info.check, info.test = carrier.check, carrier.test
        if node.type == "redirected_statement":
            self.redirected(named, source)
            body = node.child_by_field_name("body")
            inner = next((i for c, i in named if c == body), None)
            if inner is not None:
                info.check, info.test, info.pager = inner.check, inner.test, inner.pager
                info.masker, info.noop = inner.masker, inner.noop
        if node.type not in {
            "command_substitution",
            "process_substitution",
            "string",
            "concatenation",
        }:
            info.sink = any(i.sink for _, i in named)
        return info

    def command(self, node, children, info):
        fields = {
            child.id: node.field_name_for_child(i)
            for i, child in enumerate(node.children)
        }
        argument_nodes = [
            child for child, _ in children if fields[child.id] in {"name", "argument"}
        ]
        arguments = [
            value
            for child, value in children
            if fields[child.id] in {"name", "argument"}
        ]
        words = [value.literal for value in arguments]
        name, offset = executable(words)
        if name is None and info.static_unknown:
            raise Deny("unsupported static quoting in an executable name or prefix")
        info.sink = name in SINKS
        if info.sink and info.network:
            raise Deny("downloaded content is passed directly to a shell or raw Bashka")
        if name in SHELLS:
            code = shell_code(arguments[offset:])
            if code.static_unknown:
                raise Deny("unsupported static quoting in shell code")
            pipefail = shell_pipefail(arguments[offset:])
            info.network |= self.nested(code.literal, pipefail).network
        if name == "eval" and info.static_unknown:
            raise Deny("unsupported static quoting in eval code")
        if name == "eval" and all(word is not None for word in words[offset:]):
            code_words = words[offset:]
            if code_words[:1] == ["--"]:
                code_words = code_words[1:]
            info.network |= self.nested(" ".join(code_words)).network
        if info.sink:
            self.stdin(children)
        info.network |= name in FETCHERS
        operands = words[offset:]
        kind = check_kind(name, operands) if name is not None else None
        if kind is not None:
            info.check, info.test = kind
        info.pager = name if name in PAGERS else None
        counts = [value.literal or value.number for value in arguments[offset:]]
        info.drains = name == "tail" and None not in counts and bool(
            TAIL_COUNTS.fullmatch(" ".join(counts))
        )
        info.masker = name in MASKERS
        info.noop = name in {"true", ":"} and not operands
        if pipefail_on(name, operands):
            self.pipefail[-1] = True
        elif pipefail_off(name, operands):
            self.pipefail[-1] = self.reads_stages[-1]
        info.shellopt = name in OPTION_COMMANDS
        info.errexit = errexit_state(name, operands) if info.shellopt else None
        if not self.nesting and (
            name in UNSEEN_CODE or info.shellopt and lists_options(name, operands)
        ):
            self.unseen_code = True
        if words[offset - 1 : offset] == [APPLE_DIFF] and any(
            child.type == "process_substitution"
            for child, _ in children
            if fields[child.id] == "argument"
        ):
            self.sandbox_rule(f"{APPLE_DIFF} with <(...) operands")
        if (name in TMP_ANY_ARGUMENT and any(map(shared_tmp, operands))) or (
            name in TMP_LAST_ARGUMENT and operands and shared_tmp(operands[-1])
        ):
            self.sandbox_rule(f"{name} writing under /tmp")
        # A bare recursive grep this shell runs, also behind the reserved word `time`, its options
        # and NAME=value words, becomes `command grep`. Code handed to another shell is not edited.
        at = 0
        if words[:1] == ["time"] and time_is_reserved(node):
            at = 1
            while at < len(words) and words[at] and (words[at].startswith("-") or "=" in words[at]):
                at += 1
        if not self.nesting and bare_recursive_grep(words[at:]):
            target = argument_nodes[at]
            self.rewrites.append((target.start_byte, target.end_byte, b"command grep"))
        unsigned = git_unsigned(operands) if name == "git" else None
        if unsigned is not None:
            self.sandbox_issue(f"signing disabled with {unsigned}")
        op = git_split_op(operands) if name == "git" else None
        if op is not None:
            plain = offset == 1 and words[0] == "git"
            self.git_ops.append((node, op, self.nesting, plain))
        return info

    def heredoc_redirect(self, node, source):
        start = next((c for c in node.children if c.type == "heredoc_start"), None)
        if start is None:
            return
        end = next((c for c in node.children if c.type == "heredoc_end"), None)
        body = next((c for c in node.children if c.type == "heredoc_body"), None)
        word = source[start.start_byte : start.end_byte]
        self.heredoc_records[-1].append(
            Heredoc(
                word=word,
                dash=any(c.type == "<<-" for c in node.children),
                start=(start.start_byte, start.end_byte),
                row=start.start_point[0],
                end_row=end.start_point[0] if end is not None else None,
                body=(body.start_byte, body.end_byte) if body is not None else (0, 0),
                quoted=bool(set(word) & set(b"'\"\\")),
                operator=node.start_byte,
                first=first_data_row(node, source),
                rest=any(c.type not in HEREDOC_PARTS for c in node.children),
            )
        )

    def nested(self, text, pipefail=False):
        if text is None:
            return Info()
        self.nesting += 1
        try:
            return self.parse(text.encode("utf-8"), nested=True, pipefail=pipefail)
        finally:
            self.nesting -= 1

    @staticmethod
    def pipeline(children):
        network = False
        for _, info in children:
            if network and info.sink:
                raise Deny("a visible network pipeline feeds a shell or raw Bashka")
            network |= info.network

    def masked_pipeline(self, children):
        """A check piped into a pager reports the pager's status unless pipefail is on."""
        if self.pipefail[-1]:
            return
        for index, (_, info) in enumerate(children):
            pager = next((i.pager for _, i in children[index + 1 :] if i.pager), None)
            if info.check and pager:
                self.sandbox_issue(
                    f"exit status of {info.check} hidden by | {pager} without pipefail"
                )

    def sequence(self, children):
        """`check; echo …` ends with the output command's status, unless set -e is first."""
        statements = [(c, i) for c, i in children if c.type != "comment"]
        # set -e left on by the leading set/setopt/shopt statements covers everything after them.
        errexit = False
        for _, leading in statements:
            if not leading.shellopt:
                break
            if leading.errexit is not None:
                errexit = leading.errexit
        if errexit:
            return
        for (node, info), (_, after) in itertools.pairwise(statements):
            if (
                node.type != "function_definition"
                and info.check
                and after.masker
                and not after.reads_status
            ):
                self.sandbox_issue(
                    f"exit status of {info.check} overwritten by a later command"
                )

    def or_true(self, node, children):
        """`test || true` turns a failing test run into success."""
        operator = next((c.type for c in node.children if not c.is_named), None)
        if operator != "||" or len(children) != 2:
            return
        (_, before), (_, after) = children
        if before.test and after.noop:
            self.sandbox_issue(f"failure of {before.check} discarded with || true")

    def stdin(self, children):
        for child, info in children:
            if child.type not in {
                "herestring_redirect",
                "heredoc_redirect",
                "file_redirect",
            }:
                continue
            if info.network:
                raise Deny("downloaded content is redirected into a shell")
            if child.type == "herestring_redirect":
                if info.static_unknown:
                    raise Deny("unsupported static quoting in shell stdin")
                self.nested(info.literal)

    def redirected(self, children, source):
        sink = any(
            info.sink for child, info in children if child.type != "heredoc_redirect"
        )
        for node, info in children:
            if node.type == "heredoc_redirect":
                if (sink or info.sink) and info.network:
                    raise Deny("downloaded content is inserted into shell stdin")
                self.heredoc(node, source, sink or info.sink)
            elif sink and node.type == "file_redirect" and info.network:
                raise Deny("downloaded content is redirected into a shell")

    def heredoc(self, node, source, sink):
        if not sink:
            return
        end = next((c for c in node.children if c.type == "heredoc_end"), None)
        if end is not None:
            lines = source.split(b"\n")[first_data_row(node, source) : end.start_point[0]]
            self.nested(b"\n".join(lines).decode("utf-8"))


def branch_lasts(node, named):
    """Infos for the last command of each branch of an if or case statement: the then
    body's last statement (not the condition), each elif/else clause and case item."""
    infos = {child.id: info for child, info in named}
    if node.type == "case_statement":
        return [infos[c.id] for c, _ in named if c.type == "case_item"]
    lasts, then_last, in_then = [], None, False
    for child in node.children:
        if child.type == "then":
            in_then = True
        elif child.type in {"elif_clause", "else_clause", "fi"}:
            in_then = False
            if child.is_named:
                lasts.append(infos[child.id])
        elif in_then and child.is_named and child.type != "comment":
            then_last = infos[child.id]
    return ([then_last] if then_last is not None else []) + lasts


def errexit_state(name, operands):
    """Whether an option command leaves errexit on (True), alone (None) or off (False, also when a
    word is not known). Only `set` is read as turning it on."""
    if name != "set":
        named = any(w is None or "errexit" in w.lower().replace("_", "") for w in operands)
        return False if named else None
    state, words = None, iter(operands)
    for option in words:
        if option is None:
            return False
        if not re.fullmatch(r"[-+][A-Za-z]+", option):
            break  # `--` or the first positional argument
        values = [next(words, "") for letter in option if letter == "o"]
        # Behind an `-o` without a name, `+e` is a flag again.
        if any(v is None or v[:1] in {"-", "+"} for v in values):
            return False
        if "e" in option or "errexit" in values:
            state = option[0] == "-"
    return state


def lists_options(name, operands):
    """Whether an option command may print the options, or change one this cannot name."""
    if not operands or None in operands:
        return True
    if name == "shopt":
        # Without -s or -u it only reports.
        return not any(re.fullmatch(r"-[a-z]*[su][a-z]*", w) for w in operands)
    return name == "set" and re.fullmatch(r"[-+][A-Za-z]*o", operands[-1]) is not None


def pipefail_on(name, operands):
    """set -o pipefail, set -euo pipefail, setopt pipe_fail."""
    if name == "setopt":
        return any(
            w is not None and w.lower().replace("_", "") == "pipefail" for w in operands
        )
    if name != "set":
        return False
    return any(
        word == "pipefail"
        and option is not None
        and option.startswith("-")
        and not option.startswith("--")
        and option.endswith("o")
        for option, word in itertools.pairwise(operands)
    )


def lone_command(stage):
    """Whether a pipeline's first stage is one simple command, alone in its group if it has one:
    the status of a list, loop or branch may be a guard's, and that of a background job is always
    0. tree-sitter hangs the redirect of
    `cd x && pytest 2>&1 | tail` on the whole list, of which only the last command is the stage."""
    grouped = False
    while stage is not None and stage.type != "command":
        if stage.type == "redirected_statement":
            stage = stage.child_by_field_name("body")
        elif stage.type == "list" and not grouped:
            stage = stage.named_children[-1]
        elif (
            stage.type in {"subshell", "compound_statement"}
            and len(stage.named_children) == 1
            and all(c.type != "&" for c in stage.children)
        ):
            grouped, stage = True, stage.named_children[0]
        else:
            return False
    return stage is not None


def reads_elsewhere(pipeline):
    """Whether a redirect gives a stage after the first another standard input than the pipe
    (`| tail <<< x`). One behind the last stage hangs on the whole pipeline, or on the list that
    ends in it."""
    holders, last = pipeline.named_children[1:], pipeline
    while last.parent.type == "list" and last.parent.named_children[-1] == last:
        last = last.parent
    if last.parent.type == "redirected_statement":
        holders.append(last.parent)
    return any(
        redirect.type in {"heredoc_redirect", "herestring_redirect"}
        or redirect.type == "file_redirect"
        and any(c.type in {"<", "<>", "<&", "<&-"} for c in redirect.children)
        for holder in holders
        for redirect in holder.children
    )


def last_thing(node):
    """Whether the pipeline is the last thing the command does: only program, list and
    redirected_statement above it, last child each time, and not in the background."""
    child = node
    while True:
        parent = child.parent
        if parent is None or (child.next_sibling is not None and child.next_sibling.type == "&"):
            return False
        if parent.type == "redirected_statement":
            pass
        elif parent.type in {"program", "list"}:
            if child != [c for c in parent.named_children if c.type != "comment"][-1]:
                return False
        else:
            return False
        if parent.type == "program":
            return True
        child = parent


def pipefail_off(name, operands):
    """set +o pipefail (any clustering, `+eo`, `+oe`), shopt -u -o pipefail (`-uo`, `-ou`, `-u -o`),
    unsetopt pipefail, setopt nopipefail / no_pipefail."""
    words = [w for w in operands if w is not None]
    normal = [w.lower().replace("_", "") for w in words]
    if name == "unsetopt":
        return "pipefail" in normal
    if name == "setopt":
        return "nopipefail" in normal
    if name == "shopt":
        clusters = [w[1:] for w in words if w.startswith("-") and not w.startswith("--")]
        return (
            "pipefail" in words
            and any("u" in c for c in clusters)
            and any("o" in c for c in clusters)
        )
    return name == "set" and any(
        word == "pipefail"
        and option is not None
        and option.startswith("+")
        and "o" in option
        for option, word in itertools.pairwise(operands)
    )


def reads_pipe_status(root, source):
    """Whether the code reads PIPESTATUS (bash) or pipestatus (zsh) anywhere."""
    stack = [root]
    while stack:
        node = stack.pop()
        if (
            node.type == "variable_name"
            and source[node.start_byte : node.end_byte].decode("utf-8", "replace")
            in PIPE_STATUS
        ):
            return True
        stack.extend(node.children)
    return False


def running_under_claude(env=os.environ):
    """Same order as lib/run.py detect_agent: only Claude Code sets none of the other markers."""
    named = env.get("KURA_AGENT", "").strip().lower()
    if named in {"claude", "codex", "grok", "pi"}:
        return named == "claude"
    return not (env.get("GROK_PLUGIN_ROOT") or env.get("PLUGIN_ROOT"))


def project_dirs(cwd, env):
    """Where Claude Code reads project settings for this call: for CLAUDE_PROJECT_DIR and the
    payload cwd (each as given and as a real path), the directory itself and its ancestors up to
    the first one holding a `.git` entry (inclusive); with no `.git` up to the filesystem root only
    the start directory counts. When that `.git` is a file (a worktree) the main checkout it
    points to counts too. None when a `.git` file cannot be followed."""
    found = []

    def add(path):
        if path not in found:
            found.append(path)

    starts = [d for d in (env.get("CLAUDE_PROJECT_DIR"), cwd) if isinstance(d, str) and d]
    for start in starts:
        for path in {os.path.abspath(start), os.path.realpath(start)}:
            chain = [path]
            while os.path.dirname(chain[-1]) != chain[-1]:
                chain.append(os.path.dirname(chain[-1]))
            for index, directory in enumerate(chain):
                marker = os.path.join(directory, ".git")
                if not os.path.lexists(marker):
                    continue
                for kept in chain[: index + 1]:
                    add(kept)
                if os.path.isfile(marker):
                    main = main_checkout(marker)
                    if main is None:
                        return None
                    add(main)
                break
            else:
                add(path)
    return found


def main_checkout(marker):
    """The main checkout a worktree's `.git` file points to, or None if it cannot be followed."""
    try:
        with open(marker, encoding="utf-8") as handle:
            line = handle.readline().strip()
        if not line.startswith("gitdir:"):
            return None
        target = line.split(":", 1)[1].strip()
        gitdir = os.path.join(os.path.dirname(marker), target)
        common = os.path.join(gitdir, "commondir")
        if os.path.isfile(common):
            with open(common, encoding="utf-8") as handle:
                target = handle.readline().strip()
            gitdir = os.path.join(gitdir, target)
        if not target or not os.path.isdir(gitdir):
            return None
        return os.path.dirname(os.path.normpath(gitdir))
    except (OSError, ValueError, IndexError):
        return None


def managed_settings(env):
    """Managed settings files: macOS and Linux locations, or KURA_MANAGED_SETTINGS_DIR (a
    directory laid out the same way) when set, which tests use to stay hermetic."""
    bases = [env["KURA_MANAGED_SETTINGS_DIR"]] if env.get("KURA_MANAGED_SETTINGS_DIR") else [
        "/Library/Application Support/ClaudeCode",
        "/etc/claude-code",
    ]
    files = []
    for base in bases:
        files.append(os.path.join(base, "managed-settings.json"))
        files += sorted(glob.glob(os.path.join(glob.escape(base), "managed-settings.d", "*.json")))
    return files


def sandbox_enabled(cwd=None, env=os.environ):
    """Whether any Claude Code settings file says `sandbox.enabled` is true: the user settings
    ($CLAUDE_CONFIG_DIR/settings.json, else ~/.claude/settings.json), the managed settings files
    and, in every directory from project_dirs, .claude/settings.json and
    .claude/settings.local.json. A file that exists but cannot be read or parsed, a malformed
    sandbox value or an `enabled` other than false counts as enabled, and so does a worktree
    `.git` file that cannot be followed. A higher-priority `enabled: false` does not turn it off:
    the conservative direction. `--settings`, MDM and server-managed settings cannot be seen."""
    config = env.get("CLAUDE_CONFIG_DIR") or os.path.join(
        os.path.expanduser("~"), ".claude"
    )
    dirs = project_dirs(cwd, env)
    if dirs is None:
        return True
    paths = [os.path.join(config, "settings.json"), *managed_settings(env)]
    for directory in dirs:
        paths += [
            os.path.join(directory, ".claude", "settings.json"),
            os.path.join(directory, ".claude", "settings.local.json"),
        ]
    for path in paths:
        try:
            with open(path, "rb") as handle:
                settings = json.loads(handle.read(MAX_BYTES + 1))
        except FileNotFoundError:
            if os.path.islink(path):
                return True
            continue
        except (OSError, ValueError):
            return True
        if not isinstance(settings, dict):
            return True
        section = settings.get("sandbox")
        if section is None:
            continue
        if not isinstance(section, dict):
            return True
        if section.get("enabled", False) is not False:
            return True
    return False


def invalid_constant(_value):
    raise Deny("non-JSON numeric constant")


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise Deny("duplicate JSON fields")
        result[key] = value
    return result


def field(payload, snake, camel, default=None):
    if snake in payload and camel in payload and payload[snake] != payload[camel]:
        raise Deny("conflicting hook fields")
    return payload.get(snake, payload.get(camel, default))


def tool_name(payload):
    return payload.get("tool_name", payload.get("toolName"))


def command_input(payload):
    if not isinstance(payload, dict):
        raise Deny("hook payload must be an object")
    event = payload.get("hook_event_name", "PreToolUse")
    camel_event = payload.get("hookEventName", "pre_tool_use")
    if event != "PreToolUse" or camel_event not in {"pre_tool_use", "PreToolUse"}:
        raise Deny("unexpected hook event")
    names = [payload[key] for key in ("tool_name", "toolName") if key in payload]
    canonical = ["Bash" if name == "run_terminal_command" else name for name in names]
    if not canonical or any(name != canonical[0] for name in canonical):
        raise Deny("missing or conflicting tool names")
    name = canonical[0]
    tool_input = field(payload, "tool_input", "toolInput")
    truncated = field(payload, "tool_input_truncated", "toolInputTruncated", False)
    if truncated is not False:
        raise Deny("truncated or invalid tool input")
    if name == "Monitor":
        # A Monitor call without a shell command (a WebSocket watch has `ws`) has nothing to check.
        if not isinstance(tool_input, dict) or not isinstance(
            tool_input.get("command"), str
        ):
            return None
    elif name not in {"Bash", "run_terminal_command"}:
        if not isinstance(name, str):
            raise Deny("missing tool name")
        return None
    if not isinstance(tool_input, dict) or not isinstance(
        tool_input.get("command"), str
    ):
        raise Deny("shell command must be a complete string")
    command = tool_input["command"]
    if "\0" in command:
        raise Deny("shell command contains NUL")
    return command.encode("utf-8")


def alarm(_signum, _frame):
    raise Deny("handler deadline exceeded")


def rewrite(classifier, command, parser, budget, sandbox):
    """(ok, text): the command with each bare recursive grep as `command grep` and, when a hidden
    exit status is the only issue, `set -o pipefail; ` in front. text is None when nothing changes;
    ok is False when the command must be denied as it was. Every rewritten text goes through the
    whole decision again and must come out clean."""
    text = command
    for start, end, new in sorted(classifier.rewrites, reverse=True):
        text = text[:start] + new + text[end:]
    issues = classifier.sandbox_issues
    if issues:
        if OPTION_STATE.search(command) or not classifier.prefix_allowed():
            return False, None
        text = b"set -o pipefail; " + text
    if text == command:
        return True, None
    budget.bytes = budget.nodes = budget.parses = 0
    again = Classifier(parser, budget, sandbox)
    try:
        again.parse(text)
    except Deny:
        return False, None
    if again.sandbox_issues:
        return False, None
    return True, text.decode("utf-8")


def emit_deny(reason):
    if reason in INSTALLER_REASONS:
        emit(
            f"Bashka guard: {reason}. The original command was not approved or rewritten. "
            f"Only for an authorized Bash-compatible installation, explicitly retry the download piped to {shlex.quote(ENTRY)} "
            "with installer arguments only. This entry EXECUTES allowed scripts; it is not a read-only checker. "
            "For read-only analysis, download without execution and inspect/check the saved content instead. "
            "GREEN/NEUTRAL may proceed; RED, stronger gates, and errors stop. "
            "Do not silently replace sh/zsh/source-specific semantics; ask the user if needed."
        )
        return
    # Not an installer: the guard could not check this command, so naming the installer entry
    # would only read as a request to download something.
    hint = {
        PARSE_FAILURE: PARSE_HINT,
        JOINED_LINES: JOINED_HINT,
        HEREDOC_MISMATCH: HEREDOC_HINT,
    }.get(reason, "")
    hint = hint + " " if hint else ""
    emit(
        f"Bashka guard: {reason}. The original command was not run. {hint}"
        "The guard could not confirm this command is safe: rewrite it in a simpler form, "
        "do not work around the guard, and ask the user if it cannot be simplified."
    )


def emit_sandbox_deny(issues):
    fixes = []
    signing = [issue for issue in issues if issue.startswith("signing disabled")]
    git = [issue for issue in issues if issue.startswith("git ")]
    status = [
        issue for issue in issues if issue.startswith(("exit status", "failure of"))
    ]
    if len(signing) + len(git) + len(status) < len(issues):
        fixes.append(
            'Create temporary files with mktemp "$TMPDIR/name.XXXXXX" (never a fixed /tmp '
            "path), and materialize each >(...) stream as one of those files before tee "
            "uses it. Input <(...) is fine, including to plain `diff` (GNU diff on PATH); "
            "only Apple /usr/bin/diff cannot read it."
        )
    if signing:
        fixes.append(
            "Never turn commit or tag signing off (--no-gpg-sign, --no-sign, "
            "-c commit.gpgsign=false, -c tag.gpgsign=false or git config). If signing fails, "
            "stop and tell the user; the signing agent restarts with "
            f"`launchctl kickstart -k {SIGNING_AGENT}`."
        )
    if git:
        fixes.append(
            "Run each git push, fetch, pull, ls-remote, clone, worktree add, remote set-url, "
            "branch --set-upstream-to or tag-creating command as its own tool call: one plain "
            "`git <subcommand> ...` (leading env assignments and file redirects such as 2>&1 "
            "are fine) with no pipes, &&, ;, subshells, heredocs, comments or wrappers, so it "
            "matches sandbox.excludedCommands and runs outside the sandbox. A `git -C <path>` "
            "form never matches excludedCommands; if that single command fails on sandbox "
            "limits, rerun just it with dangerouslyDisableSandbox: true."
        )
    if status:
        fixes.append(
            "A test, lint, type-check or build must report its own exit status: start "
            "the command with `set -o pipefail;` when piping it into tail/head/grep/rg "
            "(or read ${PIPESTATUS[0]}), do not end the script with echo/printf/cat/true "
            "after it (put `set -e` first, end with the check, or print its $?), and "
            "never append `|| true` to a test run."
        )
    emit(
        f"Policy guard: {'; '.join(issues)}. The original command was not run. "
        f"{' '.join(fixes)}"
    )


def rewrite_output(tool_input, command):
    """The updatedInput answer as JSON text (valid JSON only), or None if it cannot be made.
    updatedInput replaces the whole input, so every other field is copied; no permissionDecision:
    this hook never allows."""
    try:
        return json.dumps(
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "updatedInput": {**tool_input, "command": command},
                }
            },
            allow_nan=False,
        )
    except (ValueError, TypeError, RecursionError):
        return None


def emit(message):
    print(
        json.dumps(
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": message,
                }
            }
        )
    )


def main():
    budget = Budget()
    signal.signal(signal.SIGALRM, alarm)
    signal.setitimer(
        signal.ITIMER_REAL, max(0.001, budget.total_due - time.monotonic())
    )
    reason = None
    issues = []
    rewritten = output = None
    try:
        raw = sys.stdin.buffer.read(MAX_BYTES + 1)
        budget.check()
        if len(raw) > MAX_BYTES:
            raise Deny("hook JSON exceeds 1 MiB")
        payload = json.loads(
            raw, object_pairs_hook=unique_object, parse_constant=invalid_constant
        )
        command = command_input(payload)
        if command is not None:
            # kura's runner put the hash-locked packages on sys.path (`--pydeps`); an import
            # failure still lands in the fail-closed deny below.
            import tree_sitter_bash
            from tree_sitter import Language, Parser

            parser = Parser(Language(tree_sitter_bash.language()))
            claude = running_under_claude()
            # Outside Claude Code every form stays denied as before.
            sandbox = (
                sandbox_enabled(payload.get("cwd"), os.environ) if claude else True
            )
            classifier = Classifier(parser, budget, sandbox)
            classifier.parse(command)
            issues = classifier.sandbox_issues
            # Claude Code gets rewrites, except for a Monitor command (its updatedInput is not
            # used by this hook) and in auto mode, which reviews a call before the hooks run and can
            # refuse the rewritten one and others of the same reply
            # (anthropics/claude-code#109300): those get the denies.
            if (
                claude
                and tool_name(payload) != "Monitor"
                and payload.get("permission_mode") != "auto"
            ):
                ok, rewritten = rewrite(classifier, command, parser, budget, sandbox)
                if ok:
                    issues = []
                if rewritten is not None:
                    output = rewrite_output(
                        field(payload, "tool_input", "toolInput"), rewritten
                    )
                    if output is None:
                        # Cannot be written as JSON: as the original command would have been.
                        issues = classifier.sandbox_issues
                        rewritten = None
        budget.check()
    except Deny as error:
        reason = str(error)
    except (
        ValueError,
        TypeError,
        KeyError,
        RecursionError,
        MemoryError,
        ImportError,
        OSError,
        RuntimeError,
        OverflowError,
        AttributeError,
        SystemError,
    ):
        reason = "invalid input or analysis failure"
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
    if reason is not None:
        emit_deny(reason)
    elif issues:
        emit_sandbox_deny(issues)
    elif rewritten is not None:
        print(output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
