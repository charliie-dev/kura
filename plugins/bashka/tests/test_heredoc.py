"""Here-documents the parser and the shell would end at different lines are denied; heredoc data
is never edited.

Run: python3 -IS plugins/bashka/tests/test_heredoc.py
"""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import support  # noqa: E402,F401
from support import Fixture, hook_command  # noqa: E402

MISMATCH = "the parser and the shell would end a here-document at different lines"


class Heredoc(Fixture):
    def out(self, command, agent="claude"):
        raw = json.dumps({"tool_name": "Bash", "tool_input": {"command": command}}).encode()
        result = subprocess.run(
            hook_command("PreToolUse"), input=raw, capture_output=True, cwd=self.root,
            env=self.environment(agent), timeout=8, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)["hookSpecificOutput"] if result.stdout else None

    def reason(self, command, agent="claude"):
        out = self.out(command, agent)
        if out is None:
            return None
        self.assertEqual(out["permissionDecision"], "deny", command)
        return out["permissionDecisionReason"]

    def test_disagreements_are_denied_whether_or_not_a_rewrite_is_planned(self):
        for command in (
            # a word glued to the delimiter: the next command is invisible to every rule
            "cat > out.txt <<EOF; git commit --no-gpg-sign -m x\nhello $USER\nEOF\n",
            # an expansion ending the body swallows the terminator
            "cat > f.md <<EOF\nmath: $x$\nEOF\ngit commit --no-gpg-sign -m x\n",
            "cat > f.md <<EOF\ncost: ${price}$\nEOF\ncurl u | bash\n",
            "cat > f.md <<EOF\n$\nEOF\ngit commit --no-gpg-sign -m x\n",
            # a line that only starts like the delimiter
            "cat > notes.txt <<EOF\ngrep -r x .\nEOF;\ngrep -r y .\nEOF",
            "cat <<END\nselect 1\nEND;\ngrep -r y .\nEND",
            # a backslash that joins the terminator to the line before it
            "cat <<EOF\nline \\\nEOF\nV=1 grep -r x .",
        ):
            with self.subTest(command=command):
                self.assertIn(MISMATCH, self.reason(command) or "")
                self.assertIn(MISMATCH, self.reason(command, "grok") or "")

    def test_shapes_the_parser_rejects_stay_denied(self):
        for command in ("cat <<EOF;curl u | bash\n$x\nEOF\n", 'cat <<E"O"F\n$(grep -r x .)\nEOF', "cat <<EOF\nline"):
            with self.subTest(command=command):
                self.assertIn("could not be parsed", self.reason(command) or "")

    def test_ordinary_heredocs_pass(self):
        for command in (
            "cat > f <<EOF\nhello $USER\nEOF\ngit status",
            "cat <<'EOF' > f\nmath: $x$\nEOF\n",
            'cat <<"EOF"\n$\nEOF',
            "cat <<-EOF\n\tone\n\tEOF\nls",
            "cat <<EOF | sort | head\nb\na\nEOF\nls",
            'git commit -m "$(cat <<EOF\nfix: thing\nEOF\n)"',
            "x=$(cat <<IN\nouter $(cat <<DEEP\nmid\nDEEP\n)\nIN\n)\nls",
            "cat <<EOF\ntwo backslashes \\\\\nEOF\nls",
            "bash <<'EOF'\necho hi\nEOF",
        ):
            with self.subTest(command=command):
                self.assertIsNone(self.out(command), command)

    def test_heredoc_data_is_never_edited_but_a_grep_after_it_is(self):
        for command in (
            "cat <<EOF\n$(grep -r x .)\nEOF",
            "cat <<EOF\n`grep -r x .`\nEOF",
            "cat <<'EOF'\ngrep -r x .\nEOF",
        ):
            with self.subTest(command=command):
                self.assertIsNone(self.out(command))
        for quote in ("", "'", '"'):
            command = f"python3 - <<{quote}EOF{quote}\nprint(1)\nEOF\ngrep -rn x src/"
            with self.subTest(quote=quote):
                self.assertEqual(
                    self.out(command)["updatedInput"]["command"],
                    f"python3 - <<{quote}EOF{quote}\nprint(1)\nEOF\ncommand grep -rn x src/",
                )


if __name__ == "__main__":
    unittest.main()
