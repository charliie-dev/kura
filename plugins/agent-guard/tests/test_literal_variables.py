"""Variables a call writes once to a literal (hooks/pre_tool_use.py: substitute_literals).

The text is rewritten before the analysis when it alone proves the value: the name is written
once, unconditionally and at top level, and mentioned nowhere else but as $NAME or ${NAME}.
Resolved calls prove the right repository is snapshotted (two repositories, a change in both) or
that the substituted command is the one judged. The table at the end has one row per condition:
its bad call must behave exactly as without the rewrite (it asks and snapshots nothing).
"""

from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import agent_guard_fixture as fx  # noqa: E402
from agent_guard_fixture import Fixture, setUpModule, tearDownModule  # noqa: E402,F401

CANNOT_TELL = "cannot tell which repository"


class Literal(Fixture):
    def git(self, repo, *args):
        return subprocess.run(
            [fx.GIT, "-C", str(repo), *args],
            capture_output=True,
            text=True,
            env={**self.env, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"},
            check=True,
        )

    def repo(self, path):
        path.mkdir(parents=True)
        self.git(path, "init", "-q")
        for key, value in (("user.email", "t@example.invalid"), ("user.name", "t")):
            self.git(path, "config", key, value)
        (path / "a.txt").write_text("one\n")
        self.git(path, "add", ".")
        self.git(path, "commit", "-q", "-m", "init")
        (path / "a.txt").write_text("two\n")
        return path

    def snapshots(self, repo):
        return self.git(repo, "for-each-ref", "--format=%(refname)", "refs/agent-safety").stdout.split()

    def setUp(self):
        super().setUp()
        self.named = self.repo(self.root / "named")
        self.other = self.repo(self.root / "other")

    def resolves(self, template):
        """The call passes and only the named repository is snapshotted."""
        command = template.replace("@R", str(self.named)).replace("@O", str(self.other))
        with self.subTest(command=command):
            before, other = len(self.snapshots(self.named)), len(self.snapshots(self.other))
            decision = self.decision(command, cwd=self.other)
            self.assertIsNone(decision, self.reason(command, self.other) if decision else None)
            self.assertEqual(len(self.snapshots(self.named)) - before, 1)
            self.assertEqual(len(self.snapshots(self.other)), other)

    def unchanged(self, template, *lookalikes):
        """The call asks as it does without the rewrite; no repository gets a snapshot."""
        command = template.replace("@R", str(self.named)).replace("@O", str(self.other))
        with self.subTest(command=command):
            self.assertEqual(self.decision(command, cwd=self.other), "ask")
            self.assertIn(CANNOT_TELL, self.reason(command, self.other))
            for repo in (self.named, self.other, *lookalikes):
                self.assertEqual(self.snapshots(repo), [])

    def as_unknown(self, template):
        """The call judged exactly as when the value is not a literal: same verdict, and the
        named repository gets no snapshot."""
        command = template.replace("@R", str(self.named)).replace("@O", str(self.other))
        plain = template.replace("R=@R", "R=$(echo @R)").replace("@R", str(self.named))
        with self.subTest(command=command):
            self.assertEqual(self.decision(command, cwd=self.other), self.decision(plain, cwd=self.other))
            self.assertEqual(self.snapshots(self.named), [])

    # -- what resolves ------------------------------------------------------------------

    def test_a_name_written_once_names_the_repository(self):
        for template in (
            'R=@R; cd "$R" && git reset --hard',
            "R=@R\ncd $R 2>/dev/null\ngit reset --hard",
            "R='@R'; git -C ${R} checkout -- a.txt",
            "B=@R; S=$B; git -C $S restore a.txt",
            "R=@R S=x; cd $R; git reset --hard",
            "R=@R; for i in 1 2; do git -C $R reset --hard; done",
            'R=@R; f() { git -C "$R" reset --hard; }; f',
            'R=@R; (cd "$R" && git reset --hard)',
            "R=@R; if true; then git -C $R reset --hard; fi",
            "R=@R S=x\ngit -C $R reset --hard\ntrue",
        ):
            self.resolves(template)

    def test_a_branch_named_through_a_variable_is_saved(self):
        self.git(self.named, "branch", "fix/42")
        command = f"R={self.named}; N=42; git -C $R switch -f fix/$N && git -C $R reset --hard HEAD~1"
        self.assertIsNone(self.decision(command, cwd=self.other))
        self.assertTrue(any("-branch-" in name for name in self.snapshots(self.named)))

    def test_a_tilde_value_is_home(self):
        repo = self.repo(self.home / "proj")
        command = "JAVA_HOME=/opt/jdk; R=~/proj; cd $R; git reset --hard"
        self.assertIsNone(self.decision(command, cwd=self.other))
        self.assertEqual(len(self.snapshots(repo)), 1)
        self.assertEqual(self.snapshots(self.other), [])

    def test_the_substituted_text_is_the_one_judged(self):
        for command, fragment in (
            ("F=--no-verify; git commit $F -m x", "skips the git hooks"),
            ('D=/x; bash -c "ls $D; sudo id"', "sudo"),
            ('D=/x\nbash -c "ls $D\nsudo id"', "sudo"),
            ('C=~/.claude; echo x > "$C/settings.json"', "a Claude setting or hook switch"),
        ):
            with self.subTest(command=command):
                self.assertEqual(self.decision(command), "ask")
                self.assertIn(fragment, self.reason(command))

    def test_a_command_name_is_not_replaced(self):
        # Typing the value out could only add questions; the call is judged as without it.
        self.assertEqual(self.decision("C=sudo; $C id"), self.decision("C=$X; $C id"))

    def test_the_same_literal_assigned_again_is_one_assignment(self):
        self.unchanged("R=@R; true && R=@R; cd $R; git reset --hard")
        self.resolves("R=@R; echo $R & R=@R; cd $R; git reset --hard")

    def test_a_c_string_that_stops_parsing_once_filled_in_keeps_the_ask(self):
        command = 'D=/data; bash -c "exec 3<> $D/f; sudo rm -rf /x"'
        self.assertEqual(self.decision(command), "ask")
        self.assertIn("cannot be parsed", self.reason(command))

    def test_values_that_are_unknown_or_hold_other_text_leave_the_call_alone(self):
        for template in (
            "R=$(echo @R); cd $R; git reset --hard",
            "R=$X; cd $R; git reset --hard",
            'R="@R x"; cd $R; git reset --hard',
            'R="@R/*"; cd $R; git reset --hard',
            "R=@R\\ x; cd $R; git reset --hard",
            "R=; cd $R; git reset --hard",
            "R=~user; cd $R; git reset --hard",
            'R="~/proj"; cd $R; git reset --hard',
            "R=@R; R=@O; cd $R; git reset --hard",
            "R=@R; R+=x; cd $R; git reset --hard",
        ):
            self.unchanged(template)

    # -- one row per condition ----------------------------------------------------------

    def test_condition_2_code_from_elsewhere(self):
        self.unchanged("export $(cat /dev/null); R=@R; cd $R; git reset --hard")
        self.unchanged('export "$K=$V"; R=@R; cd $R; git reset --hard')
        self.unchanged("source ./vars.sh; R=@R; cd $R; git reset --hard")
        self.unchanged(". ./vars.sh; R=@R; cd $R; git reset --hard")
        self.unchanged("eval \"$X\"; R=@R; cd $R; git reset --hard")
        self.unchanged("printf -v \"$N\" x; R=@R; cd $R; git reset --hard")
        self.unchanged('declare "$K=$V"; R=@R; cd $R; git reset --hard')
        self.unchanged('export -- "$K=$V"; R=@R; cd $R; git reset --hard')
        self.unchanged('builtin export "$K=$V"; R=@R; cd $R; git reset --hard')
        for sourcing in (
            "\n. ./env.sh\n",
            "[ -f env.sh ] && . ./env.sh",
            "if [ -f env.sh ]; then . ./env.sh; fi",
            "{ . ./env.sh; }",
            "command . ./env.sh",
            "time -p . ./env.sh",
            "noglob . ./env.sh",
            "case x in x) . ./env.sh ;; esac",
            "MODE=dev . ./env.sh",
            "\\. ./env.sh",
            "'source' ./env.sh",
        ):
            self.unchanged(f"R=@R; {sourcing}; cd $R && git reset --hard".replace("\n;", "\n"))
        # In a child shell it cannot touch this shell's variables, and an argument is no command.
        self.resolves("R=@R; bash -c '. /dev/null'; git add . ; git -C $R reset --hard")

    def test_condition_3_unconditional_top_level(self):
        for template in (
            "false || R=@R; cd $R; git reset --hard",
            "true && R=@R; cd $R; git reset --hard",
            "if true; then R=@R; fi; cd $R; git reset --hard",
            "for i in 1; do R=@R; done; cd $R; git reset --hard",
            'f() { R=@R; }; f; cd $R; git reset --hard',
            "(R=@R); cd $R; git reset --hard",
            "{ R=@R; } & cd $R; git reset --hard",
            "R=@R & cd $R; git reset --hard",
            "R=@R true; cd $R; git reset --hard",
            "R=@R >/dev/null\ncd $R; git reset --hard",
            "echo x | R=@R; cd $R; git reset --hard",
        ):
            self.unchanged(template)

    def test_condition_4_a_heredoc_the_parser_and_the_shell_end_alike(self):
        # The line scan confirms every heredoc ends where the parser says: values still apply.
        self.resolves("cat <<EOF\nx\nEOF\nR=@R; cd $R; git reset --hard")
        self.resolves("R=@R\ncat <<'EOF'\nx\nEOF\ncd $R; git reset --hard")
        self.resolves("R=@R\ncat <<-EOF\n\tx\n\tEOF\ncd $R; git reset --hard")
        # An unusual delimiter only limits the uses after it.
        self.resolves("R=@R; git -C $R reset --hard; cat <<E-F\nx\nE-F")

    def test_condition_4_a_heredoc_the_two_may_end_differently(self):
        # Text after the delimiter, two heredocs on a line, a heredoc in a command
        # substitution: the first `<<` limits the substitution.
        self.unchanged("cat <<EOF\nx\nEOF;\nR=@R; cd $R; git reset --hard")
        self.as_unknown("R=@R\ncat <<A <<B\nx\nA\ny\nB\ncd $R; git reset --hard")
        self.as_unknown("R=@R\ncat <<EOF; echo $(cat <<E2\nx\nE2\n)\nx\nEOF\ncd $R; git reset --hard")

    def test_condition_4_uses_after_a_heredoc_the_shell_may_read_as_its_body(self):
        # The delimiter line carries text, so the shell keeps reading the body while the parser
        # has ended it: the child bash would see $R unset.
        self.unchanged("R=@R\nbash <<'EOF'\necho hi\nEOF; cd $R && git reset --hard")

    def test_condition_5_names_the_shell_changes(self):
        self.unchanged("PWD=@R; cd $PWD; git reset --hard")
        self.unchanged("REPLY=@R; cd $REPLY; git reset --hard")

    def test_condition_6_mentions(self):
        self.unchanged("R=@R; read -r R <<< @O; cd $R; git reset --hard")
        self.unchanged("R=@R; printf -vR x; cd $R; git reset --hard")
        self.unchanged("R=@R; unset R; cd $R; git reset --hard")
        self.unchanged("R=@R; (( R = 1 )); cd $R; git reset --hard")
        self.unchanged("R=@R; echo ${R:=x}; cd $R; git reset --hard")
        # A flag that only ends in the name is no mention: git commit -m does not block m.
        self.resolves("m=@R; git commit -m x >/dev/null 2>&1; cd $m && git reset --hard")

    def test_condition_7_home_assigned_in_the_text(self):
        self.repo(self.home / "proj")
        self.unchanged("HOME=@O; R=~/proj; cd $R; git reset --hard")

    def test_condition_8_use_before_the_assignment(self):
        self.unchanged("cd $R; R=@R; git reset --hard")

    def test_condition_9_zsh_modifiers_subscripts_and_longer_names(self):
        # The text after the name would be read as a modifier, subscript or part of the name
        # by zsh, so the use stays as written. Directories with those names exist, which is
        # where a replacement would lead.
        look = [self.repo(self.root / f"named{end}") for end in (":h", "[1]", "\u03bb", "x")]
        base = f"R={self.root}/named; "
        for use in ("cd $R:h", "cd $R[1]", "cd $R\u03bb"):
            self.unchanged(base + use + "; git reset --hard", *look)
        # Every shell reads $Rx here.
        self.assertEqual(self.decision(base + "cd $R\\\nx; git reset --hard"), "ask")

    def test_condition_10_unquoted_uses_that_split_or_glob(self):
        braces = self.repo(self.root / "named{a}")
        tilde = self.repo(self.root / "named~")
        self.unchanged("IFS=,; R=@R; cd $R; git reset --hard")
        self.unchanged("R=@R; cd $R>/dev/null; git reset --hard")
        self.unchanged(f"R={self.root}/named; cd $R{{a}}; git reset --hard", braces)
        self.unchanged(f"R={self.root}/named; cd $R~; git reset --hard", tilde)
        # Quoted, the same uses are fine.
        self.resolves('IFS=,; R=@R; cd "$R"; git reset --hard')

    def test_condition_11_position_of_the_word(self):
        self.unchanged("R=@R; bash <<EOF\ncd $R\ngit reset --hard\nEOF")
        self.unchanged("R=@R; cd ${X:-$R}; git reset --hard")
        self.unchanged("R=@R; for d in $R; do cd $d; git reset --hard; done")
        self.unchanged("R=@R; [ -d $R ] && cd $d; git reset --hard")

    def test_condition_12_a_cd_that_may_not_run(self):
        self.unchanged("R=@R; if [ -d x ]; then cd $R; fi; git reset --hard")
        self.unchanged("R=@R; [ -d x ] && cd $R; git reset --hard")
        self.unchanged("R=@R; for i in 1 2; do cd $R; done; git reset --hard")
        self.unchanged("R=@R; f() { cd $R; }; f; git reset --hard")
        self.unchanged("R=@R; if [ -n \"$CI\" ]; then pushd $R; fi; git reset --hard")
        self.unchanged("R=@R; if [ -n \"$CI\" ]; then command cd $R; fi; git reset --hard")
        self.unchanged("R=@R; [ -n \"$CI\" ] && time cd $R; git reset --hard")
        self.unchanged("R=@R; [ -d x ] && \\cd $R; git reset --hard")
        self.unchanged("R=@R; [ -d x ] && 'cd' $R; git reset --hard")
        self.resolves("R=@R; \\cd $R; git reset --hard")

    def test_a_compound_command_the_parser_misreads_leaves_the_call_alone(self):
        # tree-sitter reads `time { a; b; }` and `! { …; }` as plain commands, so their body
        # would count as top-level statements.
        self.unchanged('R=@R\n[ -d x ] && time { true; cd "$R"; }\ngit reset --hard')
        self.unchanged('[ -d x ] && time { true; R=@R; }\ncd "$R"; git reset --hard')
        self.unchanged('R=@R\n[ -d x ] && ! { true; cd "$R"; }\ngit reset --hard')
        self.unchanged('time for f in x; do true; R=@R; done\ncd "$R"; git reset --hard')

    def test_code_from_elsewhere_on_a_joined_line_leaves_the_call_alone(self):
        # tree-sitter can drop the newline before a line that starts with a backslash and after
        # a pipeline of three stages, which hides what the second line runs.
        for line in ("true", "export X=1", "unset X", "echo x > f"):
            self.unchanged(f"R=@R; {line}\n\\. ./env.sh\ncd $R; git reset --hard")
        self.resolves("R=@R; git -C $R \\\n  reset --hard")

    def test_a_line_the_parser_joins_is_read_as_its_own(self):
        self.resolves("R=@R; cd @O; echo a | cat | cat\ncd $R && git reset --hard")
        self.resolves("R=@R\ncd @O\nls | sort | head\n>/dev/null cd $R 2>&1\ngit reset --hard")

    def test_the_names_the_shell_sets_itself_and_bash_names(self):
        for name in (
            "USERNAME", "pipestatus", "histchars", "HISTCHARS", "BASH_SOURCE", "BASH_ARGC",
            "SHELLOPTS", "BASHOPTS", "PIPESTATUS", "HISTSIZE", "SAVEHIST", "ERRNO", "argv",
            "match", "path",
        ):
            self.unchanged(name + "=@R; cd $" + name + "; git reset --hard")

    def test_a_decrement_counts_as_a_mention(self):
        # Only the value matters here: `n=3; ((--n)); echo $n` must not become `echo 3`.
        command = f"n=3; ((--n)); git -C {self.root}/x$n status"
        self.assertEqual(self.decision(command), self.decision(command.replace("$n", "$m")))
        self.unchanged("R=@R; ((--R)); cd $R; git reset --hard")

    def test_a_rewrite_that_stops_the_parse_leaves_the_call_as_written(self):
        # `^$b$;` becomes `^main$;`, which tree-sitter cannot read: the call would go unchecked.
        command = "b=main; echo main | grep ^$b$; sudo id"
        self.assertEqual(self.decision(command), "ask")
        self.assertIn("sudo", self.reason(command))
        self.resolves("b=main; echo main | grep ^$b$; git -C @R checkout -- a.txt")
        self.resolves("n=3; echo $n#; git -C @R checkout -- a.txt")

    def test_a_step_operator_anywhere_in_the_text_stops_the_name(self):
        zero, one = self.repo(self.root / "r0"), self.repo(self.root / "r1")
        for command in (
            f"i=1; x=$(( 5-i-- )); git -C {self.root}/r$i reset --hard",
            f"i=1; x=$((5-i--)); git -C {self.root}/r$i reset --hard",
            f"i=1; x=$((9/i--)); git -C {self.root}/r$i reset --hard",
            f"i=1; x=$((2%i++)); git -C {self.root}/r$i reset --hard",
            f"i=1; x=$((9/--i)); git -C {self.root}/r$i reset --hard",
            f"i=1; x=$((7%++i)); git -C {self.root}/r$i reset --hard",
        ):
            with self.subTest(command=command):
                self.assertEqual(self.decision(command), "ask")
                self.assertEqual(self.snapshots(zero) + self.snapshots(one), [])

    def test_a_cd_that_may_not_run_inside_a_c_string_stops_the_name(self):
        for template in (
            'R=@R; bash -c "[ -d nosuch ] && cd $R; git reset --hard"',
            'R=@R; bash -c "if [ -f nosuch ]; then cd $R; fi; git checkout -- a.txt"',
            'R=@R; sh -c "pushd $R & git reset --hard"',
            "R=@R; bash -c '[ -d nosuch ] && cd '\"$R\"'; git reset --hard'",
            "R=@R; bash -c \"bash -c '[ -d nosuch ] && cd $R; git reset --hard'\"",
            'R=@R; bash -c "[ -d nosuch ] && time { true; cd $R; }; git reset --hard"',
            'R=@R; bash -c "! for i in 1; do git -C $R reset --hard; done"',
        ):
            command = template.replace("@R", str(self.named))
            with self.subTest(command=command):
                self.assertEqual(self.decision(command, cwd=self.other), "ask")
                self.assertEqual(self.snapshots(self.named) + self.snapshots(self.other), [])
        self.resolves('R=@R; bash -c "cd $R && git reset --hard"')
        self.resolves('R=@R; bash -c "x=\\$(cd $R && git checkout -- a.txt)"')

    def test_source_after_a_keyword_or_bang_is_foreign_code(self):
        self.unchanged("R=@R; if . ./env.sh; then :; fi; cd $R && git reset --hard")
        self.unchanged("R=@R; while ! . ./env.sh; do break; done; cd $R && git reset --hard")
        self.unchanged("R=@R; until . ./env.sh; do :; done; cd $R && git reset --hard")
        self.unchanged("R=@R; time . ./env.sh; cd $R && git reset --hard")

    def test_a_function_that_runs_its_arguments_may_run_foreign_code(self):
        self.unchanged('R=@R; run() { echo "+ $*"; "$@"; }; run . ./env.sh; git -C "$R" reset --hard')
        self.unchanged('R=@R; try() { "${@:2}"; }; try 3 source env.sh; git -C "$R" reset --hard')
        self.resolves('R=@R; run() { "$@"; }; run ls; git -C "$R" add .; git -C "$R" checkout -- .')

    def test_a_long_word_does_not_use_up_the_time(self):
        self.assertIsNone(self.decision("cat > blob.hex <<'EOF'\n" + "ab12" * 25_000 + "\nEOF"))
        self.assertIsNone(self.decision("printf %s -" + "ab12" * 25_000 + " | wc -c"))

    def test_many_uses_in_one_word_or_command_do_not_use_up_the_time(self):
        self.assertIsNone(self.decision("R=/a; python3 -c \"" + "print('$R')\n" * 1500 + "\""))
        self.assertIsNone(self.decision("R=/a; ls" + " $R/x" * 4000))

    def test_a_wrapper_before_cd_is_doubtful_even_at_top_level(self):
        # zsh's `command cd` runs an external program and does not change directory.
        self.unchanged("R=@R; command cd $R; git reset --hard")
        self.unchanged("R=@R; time cd $R; git reset --hard")

    def test_heredoc_ends_the_shell_may_read_differently(self):
        # Arithmetic `<<` outside of any heredoc's data.
        self.unchanged("R=@R\necho $((1<<2))\ncd $R; git reset --hard")
        # A backslash at the end of a line in an unquoted body joins it with the delimiter.
        self.unchanged("R=@R\ncat <<EOF\nx \\\nEOF\ncd $R; git reset --hard\nEOF")
        # The parser ends the data at an indented delimiter, the shell only at a bare one.
        self.unchanged("R=@R\ncat <<'EOF'\nx\n EOF\nz\nEOF\ncd $R; git reset --hard")
        # Two heredocs on one line.
        self.as_unknown("R=@R\ncat <<A <<B\nB\nA\nx\nB\ncd $R; git reset --hard")
        # An operator at the end of the heredoc's line: its right side follows the terminator,
        # but the parser takes the first line of the data for it.
        for operator in ("&&", "||", "|"):
            self.unchanged(f"cat <<'EOF' {operator}\nx\nEOF\nR=@R\ncd $R\ngit reset --hard")
            self.unchanged(f"R=@R\ncat <<'EOF' {operator}\nx\nEOF\ncd $R\ngit reset --hard")

    def test_a_shift_operator_in_heredoc_data_is_no_heredoc(self):
        # In a body the shell expands, a command substitution may hold a real one.
        self.as_unknown("R=@R\ncat <<PY\n`echo a <<b`\nPY\ncd $R; git reset --hard")
        self.resolves("R=@R\ncat <<'PY'\nsize = 1 << 20\nPY\ngit -C $R checkout -- a.txt")
        self.resolves("R=@R\ncat <<PY\nsize = 1 << 20\nPY\ngit -C $R checkout -- a.txt")

    def test_blanks_the_shells_keep_in_the_word_leave_the_call_alone(self):
        self.unchanged("R=@R\r\ncd $R\r\ngit reset --hard")
        for blank in "\v\f\u00a0\u1680\u2003\u2028\u202f\u205f\u3000\ufeff":
            self.unchanged(f"{blank}R=@R; cd $R; git reset --hard")

    def test_a_c_string_inside_a_wrapper_or_in_mixed_quotes_that_stops_parsing_asks(self):
        for command in (
            'D=/data; env FOO=1 bash -c "exec 3<> $D/f; sudo rm -rf /x"',
            "D=/data; bash -c 'exec 3<> '\"$D\"'/f; sudo rm -rf /x'",
            'D=/data; timeout 5 bash -c "exec 3<> $D/f; sudo rm -rf /x"',
            'D=/data; env zsh -c "print -l $D/*(N); sudo rm -rf /x"',
        ):
            with self.subTest(command=command):
                self.assertEqual(self.decision(command), "ask")


if __name__ == "__main__":
    unittest.main()
