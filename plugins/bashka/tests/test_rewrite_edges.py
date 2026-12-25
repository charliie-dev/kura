"""Edges of the rewrites: dynamic shell strings, time, pipefail switched off, sandbox settings.

Run: python3 -IS plugins/bashka/tests/test_rewrite_edges.py
"""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import support  # noqa: E402
from support import Fixture, hook_command  # noqa: E402



class Edges(Fixture):
    def out(self, command, agent="claude", env=None, tool="Bash", cwd=""):
        payload = {"tool_name": tool, "tool_input": {"command": command}}
        if cwd is not None:
            payload["cwd"] = str(self.root) if cwd == "" else cwd
        result = subprocess.run(
            hook_command("PreToolUse"), input=json.dumps(payload).encode(), capture_output=True,
            cwd=self.root, env={**self.environment(agent), **(env or {})}, timeout=8, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)["hookSpecificOutput"] if result.stdout else None

    def denied(self, command, needle, **kwargs):
        out = self.out(command, **kwargs)
        self.assertIsNotNone(out, command)
        self.assertEqual(out["permissionDecision"], "deny", command)
        self.assertIn(needle, out["permissionDecisionReason"], command)

    def settings(self, path, text):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def test_grep_in_code_for_another_shell_or_eval_is_left_alone(self):
        for command in (
            'bash -c "cd $dir && grep -rn foo ."',
            "bash -c 'grep -rn foo .'",
            "sudo bash -c 'grep -rn x src/'",
            "bash <<< 'grep -rn x src/'",
            "bash <<'EOF'\ngrep -r x .\nEOF",
            'eval "grep -rn x src/"',
            "echo 'grep -r x'",
        ):
            with self.subTest(command=command):
                self.assertIsNone(self.out(command))
                self.assertIsNone(self.out(command, agent="grok"))

    def test_grep_inside_groups_branches_loops_functions_and_substitutions_is_edited(self):
        for command in (
            "if grep -rq x src/; then echo y; fi",
            "until grep -rq ready logs/; do sleep 1; done",
            "{ grep -rn x src/; }",
            "(grep -rn x src/)",
            "f() { grep -rn x src/; }; f",
            "echo $(grep -rn x src/)",
            "for f in a; do grep -rn x $f; done",
            "case $x in a) grep -rn x src/;; esac",
        ):
            with self.subTest(command=command):
                out = self.out(command)
                self.assertEqual(out["updatedInput"]["command"], command.replace("grep -r", "command grep -r"))

    def test_time_is_the_reserved_word_only_in_its_own_position(self):
        out = self.out("a && time grep -r x .")
        self.assertEqual(out["updatedInput"]["command"], "a && time command grep -r x .")
        out = self.out("time FOO=1 grep -r x .")
        self.assertEqual(out["updatedInput"]["command"], "time FOO=1 command grep -r x .")
        for command in (
            "echo a | time grep -r x .",
            "\\time grep -r x .",
            "'time' grep -r x .",
            "V=1 time grep -r x .",
        ):
            with self.subTest(command=command):
                self.assertIsNone(self.out(command))

    def test_pipefail_switched_off_anywhere_keeps_the_deny(self):
        for command in (
            "shopt -uo pipefail; pytest | tail",
            "shopt -ou pipefail; pytest | tail",
            "shopt -u -o pipefail; pytest | tail",
            "setopt nopipefail; pytest | tail",
            "setopt no_pipefail; pytest | tail",
            "unsetopt pipefail; pytest | tail",
            "set +eo pipefail; pytest | tail",
            "f() { pytest | tail; }; set +o pipefail; f",
        ):
            with self.subTest(command=command):
                self.denied(command, "hidden by | tail")
        self.assertIsNotNone(self.out("shopt -s nullglob; pytest | tail")["updatedInput"])

    def test_settings_are_found_through_a_symlinked_cwd(self):
        project = self.root / "proj"
        (project / "sub").mkdir(parents=True)
        (project / ".git").mkdir()
        self.settings(project / ".claude" / "settings.json", '{"sandbox": {"enabled": true}}')
        link = self.root / "elsewhere" / "link"
        link.parent.mkdir()
        link.symlink_to(project / "sub")
        self.denied("echo x > /tmp/review.json", "writes under /tmp", cwd=str(link))
        # And by the path as given: a link inside the project that leads out of it.
        (self.root / "outside").mkdir()
        (project / "out").symlink_to(self.root / "outside")
        self.denied("echo x > /tmp/review.json", "writes under /tmp", cwd=str(project / "out"))

    def test_a_project_file_enabling_wins_over_user_false(self):
        self.settings(self.home / ".claude" / "settings.json", '{"sandbox": {"enabled": false}}')
        self.settings(self.root / ".claude" / "settings.json", '{"sandbox": {"enabled": true}}')
        self.denied("echo x > /tmp/review.json", "writes under /tmp")

    def test_sandbox_forms_apply_under_monitor(self):
        self.settings(self.home / ".claude" / "settings.json", '{"sandbox": {"enabled": true}}')
        self.denied("echo x > /tmp/review.json", "writes under /tmp", tool="Monitor")
        self.denied("git fetch; git status", "git fetch inside a compound", tool="Monitor")

    def main_output(self, command, rewrite_result):
        guard = support.load_guard()
        raw = json.dumps({"tool_name": "Bash", "tool_input": {"command": command}}).encode()
        env = {
            "KURA_AGENT": "claude",
            "CLAUDE_CONFIG_DIR": str(self.root / "none"),
            "HOME": str(self.home),
            "CLAUDE_PROJECT_DIR": "",
            "KURA_MANAGED_SETTINGS_DIR": str(self.root / "managed"),
        }
        stdout = io.StringIO()
        with mock.patch.dict(os.environ, env), mock.patch.object(
            guard, "rewrite", return_value=rewrite_result
        ), mock.patch.object(sys, "stdin", mock.Mock(buffer=io.BytesIO(raw))), redirect_stdout(stdout):
            guard.main()
        return stdout.getvalue()

    def test_main_denies_a_hidden_status_when_the_second_decision_fails(self):
        out = json.loads(self.main_output("pytest | tail", (False, None)))["hookSpecificOutput"]
        self.assertEqual(out["permissionDecision"], "deny")
        self.assertIn("hidden by | tail", out["permissionDecisionReason"])

    def test_main_leaves_a_grep_alone_when_its_rewrite_fails(self):
        self.assertEqual(self.main_output("grep -r x .", (False, None)), "")

    def test_the_budget_is_reset_for_the_second_decision(self):
        guard = support.load_guard()
        import tree_sitter_bash
        from tree_sitter import Language, Parser

        parser = Parser(Language(tree_sitter_bash.language()))
        budget = guard.Budget()
        classifier = guard.Classifier(parser, budget)
        classifier.parse(b"grep -r x .")
        budget.bytes = guard.MAX_BYTES  # the first pass used up the byte allowance
        self.assertEqual(
            guard.rewrite(classifier, b"grep -r x .", parser, budget, True),
            (True, "command grep -r x ."),
        )


if __name__ == "__main__":
    unittest.main()
