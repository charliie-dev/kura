"""Shapes the parser or the directory tracking used to miss (hooks/pre_tool_use.py: Shell)."""

from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from agent_guard_fixture import setUpModule, tearDownModule  # noqa: E402,F401
from test_head_kept import Base  # noqa: E402


class Unseen(Base):
    """@A is the dirty repository the call starts in, @B another one."""

    def setUp(self):
        super().setUp()
        self.a, self.b = self.repo(self.root / "a"), self.repo(self.root / "b")
        (self.a / "sub").mkdir()

    def saved(self, command, where, verdict=None, cwd=None):
        """The verdict, and where the call leaves snapshots: "A", "B", "AB" or ""."""
        with self.subTest(command=command):
            before = {r: len(self.snapshots(r)) for r in (self.a, self.b)}
            text = command.replace("@A", str(self.a)).replace("@B", str(self.b))
            self.assertEqual(self.decision(text, cwd=cwd or self.a), verdict)
            found = [
                name for name, r in (("A", self.a), ("B", self.b))
                if len(self.snapshots(r)) > before[r]
            ]
            self.assertEqual("".join(found), where)

    def test_a_cd_in_front_of_a_pipeline_with_a_redirect_moves_the_shell(self):
        self.saved("cd @B && git status 2>&1 | tail -1; git reset --hard", "B")
        self.saved("cd @B && git status 2>&1 | cat 2>&1 | tail -1; git reset --hard", "B")
        self.saved("cd @B && git reset --hard 2>&1 | tail -1", "B")
        self.saved('R=@B; cd "$R" && git status 2>&1 | tail -1; git reset --hard', "B")
        # Only the last command is the stage: a cd there stays in its own shell.
        self.saved("git status && (cd @B) 2>&1 | tail -1; git reset --hard", "A")
        # But zsh runs the last one in the shell itself.
        self.saved("git status | cd @B; git reset --hard", "AB")

    def test_groups_behind_time_and_negation(self):
        for command in (
            "time (git reset --hard)",
            "time { git reset --hard; }",
            "! { git reset --hard; }",
            "! for i in 1; do git reset --hard; done",
            "time if true; then git reset --hard; fi",
            "time -p { { git reset --hard; }; }",
            "time ! { git reset --hard; }",
            "time while true; do git reset --hard; done",
            "! until true; do git reset --hard; done",
        ):
            self.saved(command, "A")
        self.saved("time for i in 1 2; do git reset --hard; cd @B; done", "AB")
        # The parser cannot read this condition.
        usage = 'time if [ "$1" = - ]; then echo usage; exit 1; fi'
        self.saved(f"{usage}; git reset --hard", "", "ask")

    def test_code_and_words_the_parser_hangs_elsewhere(self):
        self.saved("cd @B && bash <<'EOF'\ngit reset --hard\nEOF", "B")
        self.saved("bash <<'EOF'\n\\git reset --hard\nEOF", "A")
        self.saved("bash <<'EOF' \\\n\n\\git reset --hard\nEOF", "A")
        self.saved("bash <<'EOF' | cat # note \\\ngit reset --hard\nEOF", "A")
        for word in ("'\n'", '"\n"', "$'\n'", "${X:-\n}", "$((1 +\n1))", "$(\nls)", "<(\nls)"):
            self.saved(f"bash <<'EOF' | grep {word}\ngit reset --hard\nEOF", "A")
        self.saved("bash <<'EOF' && ((1 +\n1))\ngit reset --hard\nEOF", "A")
        self.saved('eval "echo a$\ngit reset --hard"', "A")
        self.saved("git 2>/dev/null reset --hard", "A")
        self.saved("git commit -qF - <<'EOF' --no-verify\nx\nEOF", "", "ask")
        self.saved("git commit -qF - <<'EOF' -m 'x\n' \\\n--no-verify\nx\nEOF", "", "ask")
        self.saved("true && cd @B > ~/.claude/settings.json", "", "ask")
        self.saved("a | b > ~/.claude/settings.json", "", "ask")
        self.saved("cd @B <<'EOF' && git reset --hard\nx\nEOF", "B")
        self.saved("cd @B <<'EOF' || exit 1\nx\nEOF\ngit reset --hard", "B")
        self.saved("cd @B <<'EOF' | cat\nx\nEOF\ngit reset --hard", "A")
        self.saved("cd @B && cat <<'EOF' | cat\nx\nEOF\ngit reset --hard", "B")

    def test_a_cd_that_may_not_run_leaves_both_directories(self):
        for command in (
            "[ -f nofile ] && cd @B; git reset --hard",
            "[ -d @B ] && cd @B; git reset --hard",
            "if x; then cd @A; else cd @B; fi; cd sub; git reset --hard",
            "if false; then cd @B; fi; git reset --hard",
            "if false; then cd @B; else cd sub; fi; git reset --hard",
            "for d in 1; do cd @B; done; git reset --hard",
            "for d in 1 2; do git reset --hard; cd @B; done",
            "while read -r d; do cd @B; done < /dev/null; git reset --hard",
            "if x; then cd @B; elif y; then cd sub; fi; git reset --hard",
            "case x in y) cd @B;; esac; git reset --hard",
            "command cd @B; git reset --hard",
        ):
            self.saved(command, "AB")
        self.saved("case x in y) cd @B;; x) git reset --hard;; esac", "A")
        self.saved("cd @B | git reset --hard", "A")
        self.saved("pushd @B; popd; git reset --hard", "", "ask")
        self.saved("cd; git reset --hard", "", "ask")
        # A later cd that runs for sure settles it, and a place without a repository is no reason
        # to ask.
        self.saved("[ -f nofile ] && cd @B; cd @B; git reset --hard", "B")
        self.saved("[ -d x ] && cd @B; git reset --hard", "B", cwd=self.root)
        self.saved("for d in 1 2; do cd sub; done; cd @B || true; git reset --hard", "B")
        # A round starts where the last one ended, where a relative cd may fail.
        self.saved("for d in 1 2; do cd sub; git reset --hard; done", "A")
        self.saved('for d in 1 2; do git reset --hard; cd "$D"; done', "A", "ask")
        self.saved("while true; do mkdir -p new; cd new; done; git reset --hard", "", "ask")
        # From a place that is not known a relative cd leads to another such place.
        for move in ('cd "$D"', "cd -", "popd", 'if x; then cd "$D"; fi'):
            self.saved(f"{move}; cd sub || exit 1; git reset --hard", "", "ask")
        self.saved('cd "$D"; cd sub || git reset --hard', "", "ask")
        self.saved('cd "$D"; cd @B || exit 1; git reset --hard', "B")
        # Each of these lines may end in two places for every one it starts in.
        lines = "".join(f"mkdir -p d{n} && cd d{n} && make && cd ..\n" for n in range(20))
        self.saved(lines, "")
        self.saved(f"{lines}git reset --hard", "", "ask")
        self.saved(f"{lines}cd @B && git reset --hard", "B")
        # An unknown directory in one branch still asks.
        self.saved('if x; then cd "$D"; else true; fi; git reset --hard', "", "ask")
        # Inside a chain everything before has succeeded.
        self.saved("true && cd @B && git reset --hard", "B")
        self.saved("true && cd @B && false; git reset --hard", "AB")
        # A job in the background moves nothing, but zsh puts only the last of a list there.
        self.saved("cd @B & git reset --hard", "A")
        self.saved("cd @B && sleep 0 & git reset --hard", "AB")
        self.saved("cd @B && sleep 0 > /dev/null 2>&1 & git reset --hard", "AB")
        self.saved("cd @B && sleep 0 2>&1 | cat & git reset --hard", "AB")
        self.saved("cd @B && { cd @A; } & git reset --hard", "AB")

    def test_what_failed_is_told_from_what_succeeded(self):
        for command in (
            "if cd @B && test -f nofile; then true; else git reset --hard; fi",
            "if cd @B && test -f nofile; then true; elif true; then git reset --hard; fi",
            "if ! cd @B; then echo failed; else git reset --hard; fi",
            "if ! { cd @B; }; then exit 1; fi; git reset --hard",
            "until cd @B; do true; done; git reset --hard",
            "while ! cd @B; do sleep 1; done; git reset --hard",
            "while cd @B; do break; done; git reset --hard",
            "if true; then cd @B && false; fi || git reset --hard",
            "cd @B || cd @A; git reset --hard",
            "cd @B || { echo failed; exit 1; }; git reset --hard",
            "go() { cd @B || return 1; }; go && git reset --hard",
            "go() { cd @B && false || return 1; }; go || git reset --hard",
        ):
            self.saved(command, "B")
        # The directory is there now; the call may still wait for it to go, or remove it.
        for command in (
            "while [ -d sub ]; do sleep 1; done; git reset --hard",
            "rmdir sub; [ -d sub ] || git reset --hard",
            "rmdir sub; if [ -d sub ]; then echo still there; exit 1; fi; git reset --hard",
        ):
            self.saved(command, "A")
        self.saved("go() { if x; then cd @B; return; fi; }; go; git reset --hard", "AB")
        # Also the second time, when the inner loop is not read again.
        for body in (
            "cd @A; for d in 1 2; do cd @B; return; done; cd @A",
            "for d in 1; do cd @A; for e in 1; do cd @B; break 2; done; cd @A; done",
        ):
            self.saved(f"go() {{ {body}; }}; go; cd sub; go; git reset --hard", "AB")
        for command in (
            "for d in 1 2; do if x; then cd @B; break; fi; cd @A; done; git reset --hard",
            "for d in 1 2; do git reset --hard; cd @B; continue; cd @A; done",
            "for d in 1 2; do git reset --hard; cd @B; [ -f nofile ] && exit 1; done",
            "for d in 1; do for e in 1; do cd @B; break 2; done; cd @A; done; git reset --hard",
        ):
            self.saved(command, "AB")
        # Outside of a loop or function they do nothing. In a function that a loop calls, `break`
        # leaves the loop in bash 3.2 and zsh.
        self.saved("continue; return; git reset --hard", "A")
        self.saved("stop() { cd @B; break; }; for d in 1 2; do stop; git reset --hard; done", "B")
        for stop in ("break", "continue", "for e in 1; do break 2; done"):
            loop = "for d in 1 2; do stop; cd @A; done; git reset --hard"
            self.saved(f"stop() {{ cd @B; {stop}; }}; {loop}", "AB")
            self.saved(f"stop() {{ cd @B; {stop}; }}; go() {{ stop; }}; {loop.replace('stop', 'go')}", "AB")
            self.saved(f"stop() {{ cd @B; {stop}; }}; {loop.replace('stop', '(stop)')}", "A")
            self.saved(f"stop() {{ cd @B; {stop}; }}; go() {{ (stop); }}; {loop.replace('stop', 'go')}", "A")
        # A command whose redirect cannot be opened does not run.
        self.saved("exit 0 < missing; git reset --hard", "A")
        for moves in ("cd @B", "{ cd @B; }", "go() { cd @B; }; go"):
            self.saved(f"{moves} > missing/log; git reset --hard", "AB")
            self.saved(f"{moves} > /dev/null 2>&1; git reset --hard", "B")
        # A command or code that cannot fail here leaves nowhere to go on from.
        self.saved("eval 'cd @B' || git reset --hard", "")
        self.saved("eval '[ -f nofile ] && cd @B' || git reset --hard", "A")
        self.saved("bash -c 'cd @B' || git reset --hard", "A")
        for run in ("nix-shell --run 'cd @B; exit'", "mise x node -c 'cd @B; exit'", "nix develop <<'EOF'\ncd @B; exit\nEOF"):
            self.saved(f"{run}\ngit reset --hard", "A")
        self.saved("exit 0; git reset --hard", "")
        self.saved("(exit 1); git reset --hard", "A")
        (self.root / ".claude").mkdir()
        settings = f"if ! cd {self.root}/.claude; then exit 1; else echo x > settings.json; fi"
        self.saved(settings, "", "ask")
        # The redirect of a group, a function or `eval` is opened before what moves the shell.
        for moves in ("{ cd @B; echo x; }", "go() { cd @B; }; go", "eval 'cd @B; echo x'"):
            self.saved(f"{moves} > settings.json", "", "ask", cwd=self.root / ".claude")

    def test_a_conflict_elsewhere_is_no_reason_to_ask(self):
        self.git(self.a, "checkout", "-q", "--", ".")
        self.git(self.a, "tag", "start")
        for name, text in (("one", "1"), ("two", "2")):
            self.git(self.a, "checkout", "-q", "-b", name, "start")
            (self.a / "a.txt").write_text(text)
            self.git(self.a, "commit", "-qam", name)
        self.git(self.a, "merge", "-q", "one", check=False)
        self.saved("cd @B || exit 1; git reset --hard", "B")
        self.saved("[ -d @B ] && cd @B; git reset --hard", "B", "ask")

    def test_the_directories_of_a_repository_share_a_snapshot(self):
        self.saved("[ -f nofile ] && cd sub; git reset --hard", "A")
        self.saved("mkdir new; cd new; git reset --hard", "A")
        self.assertEqual((self.root / "state/agent-guard/snapshots.log").read_text().count("\n"), 2)
        # A link leads to where it points.
        (self.b / "sub").mkdir()
        (self.a / "link").symlink_to(self.b / "sub")
        self.saved("[ -f nofile ] && cd link; git reset --hard", "AB")
        # Two worktrees need a snapshot each, and they share the refs.
        self.git(self.a, "worktree", "add", "-q", str(self.root / "wt"))
        (self.root / "wt/a.txt").write_text("changed there\n")
        before = len(self.snapshots(self.a))
        self.saved("[ -f nofile ] && cd ../wt; git reset --hard", "A")
        self.assertEqual(len(self.snapshots(self.a)), before + 2)

    def test_a_directory_made_in_the_call_belongs_to_the_repository_around_it(self):
        self.saved("mkdir new && cd new && git reset --hard", "A")
        self.saved("git init -q && mkdir new && cd new && git reset --hard", "A")
        self.saved("false && cd @B; mkdir new && cd new && git reset --hard", "AB")
        # Where it may fail to be made, the shell may still be where it was.
        for made in ("git clone https://example.invalid/r ../new", "git worktree add ../new", "mkdir -p /no/new"):
            place = made.split()[-1]
            self.saved(f"{made}; cd {place}; git reset --hard", "A")
            self.saved(f"{made} && cd {place} && git reset --hard", "")
        (self.root / "old").mkdir()
        again = "rm -rf ../old; git clone https://example.invalid/r ../old"
        self.saved(f"{again}; cd ../old; git reset --hard", "A")

    def test_a_function_runs_where_it_is_called(self):
        self.saved("f() { git reset --hard; }; cd @B; f", "AB")
        self.saved("go() { cd @B; }; go; git reset --hard", "B")
        self.saved("go() { cd @B; }; git reset --hard", "A")
        # A name known only at run time may be any of them.
        for run in ('fn=$1; "$fn"', "for step in $STEPS; do $step; done", 'run() { "$@"; }; run go'):
            self.saved(f"go() {{ cd @B; }}; {run}; git reset --hard", "AB")
        self.saved('clean() { git reset --hard; }; cd @B; "$1"', "AB")
        self.saved('go() { cd @B; }; clean() { git reset --hard; }; "$1"', "A")
        self.saved("f() { git reset --hard; f; }; f", "A")
        # One may take the name of a builtin.
        self.saved("cd() { pushd @B; }; cd @A; git reset --hard", "B")
        self.saved('cd() { builtin cd "$@" && ls; }; cd @B; git reset --hard', "", "ask")
        # Behind a prefix no function is found, and `exit` is none of the shell's.
        for run in ("nohup go", "env X=1 go", "builtin go"):
            self.saved(f"go() {{ cd @B; }}; {run}; git reset --hard", "AB")
        self.saved("go() { cd @B; }; nohup go || git reset --hard", "A")
        self.saved("go() { cd @B; }; xargs go < a.txt; git reset --hard", "A")
        self.saved("env exit; git reset --hard", "A")
        self.saved("go() { builtin return; cd @B; }; go; git reset --hard", "AB")
        self.saved("builtin -- cd @B; git reset --hard", "B")
        self.saved("command cd @B || git reset --hard", "A")
        self.saved("mise x -- cd @B; git reset --hard", "A")
        self.saved("go() { git reset --hard && cd @B && go; }; go", "AB")
        # The definition is read as well, which says nothing about where the call runs.
        reset = 'reset_repo() { git -C "$1" fetch -q && git -C "$1" reset --hard; }; '
        self.saved(f'{reset}main() {{ for r in @A @B; do reset_repo "$r"; done; }}; main', "", "ask")
        self.saved("go() { cd deep; git reset --hard; }; mkdir @B/deep; cd @B; go", "B")
        # One that nothing here calls may run in a shell it is exported to.
        self.saved(f"{reset}export -f reset_repo; ls | xargs -I{{}} bash -c 'reset_repo {{}}'", "", "ask")
        self.saved("f() { git reset --hard; }; f", "", "ask", cwd=self.root)
        self.saved('f() { for d in a b; do cd "$d" && git reset --hard; done; }; f', "", "ask")
        self.saved("a() { b; }; b() { c; }; c() { d; }; d() { e; }; e() { git reset --hard; }; cd @B; a", "AB")
        # One defined in a child shell ends with it.
        self.saved("(f() { cd @B; }; f); f; git reset --hard", "A")
        self.saved("go() { cd @B; }; bash -c 'go; git reset --hard'", "A")
        self.saved("bash() { [ -f nofile ] && cd @B; }; bash || git reset --hard", "A")
        # Read again once the call has made a directory.
        self.saved("go() { cd sub || git reset --hard; }; go; cd @A; rm -r sub; mkdir sub; go", "A")
        # Called over and over, each body is read once per place.
        calls = "; ".join(["f"] * 60)
        nested = "".join(f"{n}() {{ {'; '.join([m] * 60)}; }}; " for n, m in (("e", "true"), ("d", "e"), ("c", "d"), ("f", "c")))
        self.saved(f"{nested}{calls}; git reset --hard", "A")

    def test_commands_run_by_other_commands(self):
        self.saved("builtin cd @B; git reset --hard", "B")
        self.saved("git diff --name-only | xargs git checkout --", "A")
        self.saved("ls | xargs -n 1 echo", "")
        self.saved("git ls-files -m | xargs git checkout", "A")
        self.saved("git checkout -- --detach", "A")
        self.saved('xargs "$OPTS" -n 1 git checkout -- < list', "A")
        self.saved('echo "$(cd @B && git log -1)"; git reset --hard', "A")
        self.saved('cd "$(git reset --hard; pwd)"', "A")
        self.saved("for f in $(git reset --hard); do true; done", "A")
        self.saved("trap 'git reset --hard' EXIT", "A")
        self.saved("trap -- 'git reset --hard' EXIT; cd @B; true", "AB")
        for body in ("cd @B; make || exit 1; cd @A", "for d in 1; do cd @B; make || exit 1; cd @A; done"):
            self.saved(f"build() {{ {body}; }}; build; trap 'git reset --hard' EXIT; build", "AB")
        self.saved("undo() { git checkout -- .; }; trap undo EXIT; cd @B; true", "AB")
        other = "export GIT_DIR=@B/.git GIT_WORK_TREE=@B"
        self.saved(f"trap 'git reset --hard' EXIT; {other}; exit 0", "", "ask")
        for code in ("({} cd @B)", "{{ {} cd @B; }} | cat", "{{ {} cd @B; }} &"):
            self.saved(code.format("trap 'git reset --hard' EXIT;"), "AB")
        self.saved("(undo() { git reset --hard; }; trap undo EXIT; cd @B)", "AB")

    def test_lines_and_heredocs_the_parser_reads_wrong(self):
        self.check(
            [
                ("git log | sort | head\nterraform apply 2>&1 | tail", "ask"),
                ("git log | sort | head\nterraform plan 2>&1 | tail", None),
                ("ssh prod-web1 'bash -s' <<'EOF' 2>&1 | head\nsystemctl restart x\nEOF", "ask"),
                ("cat <<'EOF' 2>&1 | head\nx\nEOF\nterraform apply", "ask"),
                ("bash -c 'a | b | c\nterraform apply 2>&1 | tail'", "ask"),
            ]
        )
        self.saved("cd @B\nls | sort | head\ngit reset --hard", "B")

    def test_a_command_named_by_a_variable(self):
        self.check(
            [
                ("TF=terraform; $TF apply", "ask"),
                ("TF=terraform; $TF plan", None),
                ('V=1.2; TF="mise x terraform@$V -- terraform"; nohup $TF apply x.tfplan &', "ask"),
                ('if x; then TF=terraform; else TF=tofu; fi; "$TF" destroy', "ask"),
                ("export G=gcloud; $G projects delete x --quiet", "ask"),
                ('cmd=(terraform); cmd+=(apply -auto-approve); "${cmd[@]}"', "ask"),
                ('cmd=(terraform); cmd+=(plan); "${cmd[@]}"', None),
                ('cmd=(\n# deploy\nterraform apply\n); "${cmd[@]}"', "ask"),
                ('c=(terraform); if x; then c+=(plan); else c+=(apply); fi; "${c[@]}"', "ask"),
                ('c=(); [ -n "$DRY" ] && c+=(echo); c+=(terraform apply); "${c[@]}"', "ask"),
                ("c=(terraform); " + "".join(f"x && c+=(-x{n}); " for n in range(12)) + 'c+=(apply); "${c[@]}"', "ask"),
                ('run() { "$@"; }; c=(terraform apply); run "${c[@]}"', "ask"),
                ('run() { "$@"; }; c=(terraform plan); run "${c[@]}"; say() { echo "$1"; }; T="terraform apply"; say "$T"', None),
                ("C=sudo; $C id", "ask"),
                # With no value the next word is the command.
                ('RUN=""; [ -n "$DRY" ] && RUN=echo; $RUN terraform apply', "ask"),
                ('DRY=; run() { $DRY "$@"; }; run terraform apply', "ask"),
                ('RUN=echo; $RUN terraform apply; NONE=; $NONE; "$NONE" terraform apply', None),
                ("TF=terraform; $TF >/dev/null 2>&1 apply", "ask"),
                # One word with a blank in it, which names no command.
                ('C="terraform apply"; "$C"', None),
                # What a substitution prints is not the words it is written with.
                ('C="git commit $(flags --no-verify )"; $C', None),
                # Judged with some of its values only, within the time a call has.
                ("\n".join(f'C="git log -{n}"; $C' for n in range(300)), None),
                ('C="terraform apply"; $C; ' + "; ".join(f"C=c{n}" for n in range(31)), "ask"),
            ]
        )

    def test_a_function_that_runs_its_arguments(self):
        self.check(
            [
                ('run() { echo "+ $*"; "$@"; }; run terraform apply', "ask"),
                ('run() { "$@"; }; run terraform plan; run git commit -m sudo', None),
                ('try() { local n=$1; shift; "$@"; }; try 3 sudo id', "ask"),
                ('try() { "${@:2}"; }; try 3 terraform apply', "ask"),
                ('tf() { terraform -chdir=x "$@"; }; tf apply', "ask"),
                ('a() { b "$@"; }; b() { "$@"; }; a terraform apply', "ask"),
                ('f() { f "$@" x; }; f a', None),
                ('run() { "$@"; }; run run terraform apply', "ask"),
                # Each definition may be the one that runs.
                ('if x; then run() { "$@"; }; else run() { echo "$@"; }; fi; run terraform apply', "ask"),
                ('run() { "$@"; }; x && run() { echo "$@"; }; run terraform plan', None),
                ('run() { echo; }; go() { run terraform apply; }; go; run() { "$@"; }; go', "ask"),
                ('run() { echo; }; go() { for i in 1; do run sudo id; done; }; go; run() { "$@"; }; go', "ask"),
                ('each() { [ $# = 0 ] && return; $1; shift; each "$@"; }; each ls id w "sudo id"', "ask"),
                ('w() { q sudo id; }; trap w EXIT; q() { "$@"; }; q ls', "ask"),
                ('for i in 1 2; do q sudo id; q() { "$@"; }; done', "ask"),
                ('w() { q sudo id; }; q() { [ "$1" = ls ] && w; "$@"; }; q ls', "ask"),
                ('go() { run sudo id; }; go; run() { "$@"; }; go', "ask"),
                ("for i in 1; do eval 'f() { :; }'; done", None),
                ('f() { f() { echo "$1"; }; f "$@"; }; f a', None),
                ('a() { b() { a "$@"; }; a() { b "$@"; }; a x; }; b() { a y; }; a z; b', None),
                ('try() { for i in 1 2; do "$@" && return; done; }; try ls; try terraform apply', "ask"),
                # Only an unquoted one is split into words.
                ('run() { $1; }; run "terraform apply"', "ask"),
                ('run() { "$1"; }; run "terraform apply"', None),
                ('run() { git commit -m "$*"; }; run fix --no-verify', None),
                # The name of the file it writes there can be read.
                ('run() { "$@"; }; run cp "$D/notes.txt" ~/.claude/', None),
                ('run() { "$@"; }; run cp "$D/settings.json" ~/.claude/', "ask"),
            ]
        )
        self.saved('run() { "$@"; }; cd @B; run git reset --hard', "B")

    def test_arguments_that_shift_or_set_change(self):
        self.check(
            [
                ('run() { shift; "$@"; }; run terraform apply', None),
                ('run() { set -x; "$@"; }; run terraform apply', "ask"),
                ('run() { if [ "$1" = -v ]; then shift; fi; "$@"; }; run terraform apply', "ask"),
                ('run() { [ "$1" = -v ] && shift; "$@"; }; run -v terraform apply', "ask"),
                ('run() { while [ "$1" = -v ]; do shift; done; "$@"; }; run -v -v terraform apply', "ask"),
                ('run() { shift $((OPTIND - 1)); "$@"; }; run -v terraform apply', "ask"),
                ('run() { shift $((OPTIND - 1)); "$@"; }; run -v terraform plan', None),
                ('run() { while [ $# -gt 0 ]; do $1; shift; done; }; run ls "terraform apply"', "ask"),
                ('run() { while x; do set -- "$@" y; done; "$@"; }; run terraform apply', "ask"),
                ('run() { (shift); "$@"; }; run terraform apply', "ask"),
                ('set -- terraform apply; "$@"', "ask"),
                ('set -- sudo id; shift & "$@"', "ask"),
                ('set -- terraform plan; "$@"', None),
                ('run() { set -- terraform "$@"; "$@"; }; run apply', "ask"),
            ]
        )
        # The second round runs it somewhere else.
        self.saved('set -- git reset --hard; for d in 1 2; do "$@"; cd "$D"; done', "A", "ask")
        # Within the time a call has.
        defines = 'cc_() { for f in $D; do set -- "$@" -D "$f"; done; cc -c "$@"; }; '
        self.check([(defines + "; ".join(f"cc_ f{n}.c" for n in range(60)), None)])
        flags = "".join(f'[ -n "$O{n}" ] && set -- "$@" --o{n}; ' for n in range(20))
        self.check([(f'go() {{ {flags}"$@"; }}; go {c}', v) for c, v in (("git log", None), ("terraform apply", "ask"))])

    def test_a_repository_named_at_run_time_asks(self):
        self.saved("GIT_DIR=@B/.git GIT_WORK_TREE=@B sh -c 'git reset --hard'", "", "ask")
        self.saved('git --git-dir="$X" reset --hard', "", "ask")
        branch = "if x; then export GIT_DIR=@B/.git GIT_WORK_TREE=@B; else true; fi; git reset --hard"
        self.saved(branch, "", "ask")
        self.saved('ls | while read d; do cd "$d"; done; git reset --hard', "", "ask")
        self.saved("git $OPTS status", "")

    def test_a_file_with_only_a_new_timestamp_does_not_ask(self):
        clean = self.repo(self.root / "clean", dirty=False)
        os.utime(clean / "a.txt", (1_600_000_000, 1_600_000_000))
        self.assertIsNone(self.decision("git reset --hard", cwd=clean))
        self.assertEqual(self.snapshots(clean), [])


if __name__ == "__main__":
    unittest.main()
