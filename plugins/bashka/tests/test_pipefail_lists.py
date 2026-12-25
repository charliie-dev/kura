"""The `set -o pipefail; ` prefix is added only for two closed lists; everything else keeps the deny.

TAIL_ONLY: every pipeline of the command is a check followed only by `tail` stages.
LAST_PIPELINE: the command has one pipeline, of two stages (a check, then another pager), and it is
the last thing the command does.

Run: python3 -IS plugins/bashka/tests/test_pipefail_lists.py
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

TAIL_ONLY = (
    "pytest -q 2>&1 | tail -5",
    "cd x && pytest -q 2>&1 | tail -5",
    "pytest -q | tail -5 && echo done",
    "pytest | tail -1; make 2>&1 | tail -3",
    'pytest | tail -3; echo "exit=$?"',
    "pytest | tail -1 || echo failed",
    "if pytest | tail -1; then echo ok; fi",
    "f() { pytest | tail -1; }; f",
    'x=$(pytest | tail -1); act "$x"',
    "set -e; pytest -q 2>&1 | tail -5; echo done",
    "set -u; set -e; pytest -q 2>&1 | tail -5; echo done",
    "shopt -s nullglob\nset -e\npytest -q 2>&1 | tail -5\necho done",
    "(pytest -q) 2>&1 | tail -n 5",
    "pytest | tail -n +2 | tail --lines=20; act next",
    "nix -j 8 build .#x 2>&1 | tail -5; act next",
    "bash -c '. ./env.sh'; pytest | tail -1",
    "time -p make 2>&1 | tail -3",
)
LAST_PIPELINE = (
    "pytest | head -5",
    "uv run pytest | grep FAIL",
    "cd x && cargo clippy 2>&1 | rg warning",
    "make 2>&1 | grep -c error > count.txt",
    "set -e; pytest -q | head -3",
    "a && b || pytest | rg FAIL",
)
DENIED = (
    # a pager other than tail in the middle, or a status used
    "cargo clippy 2>&1 | grep -E '^(warning|error)' | head -20",
    "set -e\nnpx tsc --noEmit 2>&1 | grep 'error TS' | head -20\nact build",
    "set -e; n=$(ruff check . 2>&1 | grep E501 | wc -l); act \"$n\"",
    "if make 2>&1 | grep -i warning | head -5; then act install; else act abort; fi",
    "yes | make install | tail -1 && act next",
    "make 2>&1 | head -1 && act run",
    "set -e\npytest 2>&1 | head -1\nact package",
    "pytest -q 2>&1 | tail -3; git status --short | head -5",
    "pytest -q 2>&1 | tail -3; grep -n FIXME a.py | head -5",
    "pytest -q 2>&1 | tail -3; diff a.py b.txt | head -20",
    "pytest -q | tail -1; files=($(git log | head -3)) && act got",
    'pytest -q | tail -1; base="${base:-$(git log | head -1)}" && act got',
    "pytest -q | tail -1; if $(git log | grep -q commit); then act hit; else act miss; fi",
    'p=commit; pytest -q | tail -1; eval "git log | grep -q $p" && act hit || act miss',
    'pytest -q 2>&1 | grep -q FAILED && echo "tests failed" || echo "tests ok"',
    'if make 2>&1 | grep -q "Error"; then echo "build failed"; else echo "build ok"; fi',
    "make 2>&1 | grep -i error && echo BAD || echo GOOD",
    "vitest run | tail -1; seq 1 300000 | grep -q 5 && echo hit || echo miss",
    "pytest | tail -1; ls | grep -q x; echo $?",
    "pytest | tail -1; ! ls | grep -q x",
    "pytest | tail -1; { ls | grep -q x; } && echo hit",
    "pytest | tail -1; ls | tail -1",
    "pytest | head -3 &",
    "make | tail -5 build.log; act next",
    "make | tail -5 build.log",
    "cd x && make | tail -5 < build.log",
    'make | tail -n "$N"; act next',
    "pytest | head -3; act next",
    "x=$(pytest | head -3); act \"$x\"",
    # a group, loop or branch before the pipe: its status may be a guard's
    'for d in a b; do [ -f "$d/p" ] && (cd "$d" && npm test); done 2>&1 | tail -20 && act publish',
    "{ [ -f Makefile ] && make; } 2>&1 | tail -5 || act report",
    "{ cd sub; [ -f Makefile ] && make; } 2>&1 | tail -5 || act report",
    "([ -f Makefile ] && make) 2>&1 | head -5",
    "[ -d x ] && { [ -f Makefile ] && make; } 2>&1 | tail -5",
    "if [ -f p ]; then npm test; else grep -q x y; fi | tail -3",
    "(pytest -q &) 2>&1 | tail -3",
    "{ pytest & } | tail -3",
    # a later stage that does not read the pipe
    'pytest | tail <<< "x" && act next',
    "pytest | tail -5 < build.log; act next",
    # the option itself is read, listed, exported or set
    "shopt -q -o pipefail && act marker; pytest | tail",
    "[[ -o pipefail ]] && act marker; pytest | tail",
    "export SHELLOPTS; pytest | tail",
    "set -o; pytest | tail",
    "(set -o pipefail); pytest | tail",
    "set +oe pipefail; pytest | tail",
    "set -o pipefail; set +oe pipefail; pytest | tail",
    "set -o > options.txt; pytest | tail",
    '"set" -o; pytest | tail',
    "set; pytest | tail",
    "shopt -o; pytest | tail",
    'opt=pipe; opt+=fail; shopt -u -o "$opt"; pytest | tail',
    # another command under the name `tail`
    "tail() { head -n 1; }; pytest -v | tail && act pass",
    "alias tail='head -n 1'\npytest -v | tail && act pass",
    # code from elsewhere at the top level, and pipefail turned off
    'eval "$x"; pytest | tail',
    "source env.sh && pytest -q 2>&1 | tail -5",
    ". ./env.sh; pytest | tail",
    'builtin eval "$x"; pytest | tail',
    "trap 'a | grep -q b && c' EXIT; pytest | tail",
    "! { trap 'a | grep -q b && c' EXIT; }; pytest | tail",
    "set +o pipefail; pytest | tail",
    "shopt -u -o pipefail; pytest | tail",
    "unsetopt pipefail; pytest | tail",
    "setopt nopipefail; pytest | tail",
)


class PipefailLists(Fixture):
    def out(self, command, agent="claude"):
        raw = json.dumps({"tool_name": "Bash", "tool_input": {"command": command}, "cwd": str(self.root)}).encode()
        result = subprocess.run(
            hook_command("PreToolUse"), input=raw, capture_output=True, cwd=self.root,
            env=self.environment(agent), timeout=8, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)["hookSpecificOutput"] if result.stdout else None

    def test_rewritten(self):
        for command in TAIL_ONLY + LAST_PIPELINE:
            with self.subTest(command=command):
                out = self.out(command)
                self.assertIsNotNone(out, command)
                self.assertEqual(out["updatedInput"]["command"], "set -o pipefail; " + command)

    def test_denied_as_on_main(self):
        for command in DENIED:
            with self.subTest(command=command):
                out = self.out(command)
                self.assertIsNotNone(out, command)
                self.assertEqual(out["permissionDecision"], "deny", command)
                self.assertIn("hidden by | ", out["permissionDecisionReason"])

    def test_other_agents_and_monitor_keep_every_deny(self):
        for command in TAIL_ONLY + LAST_PIPELINE:
            with self.subTest(command=command):
                for agent in ("grok", "codex"):
                    self.assertEqual(self.out(command, agent)["permissionDecision"], "deny", command)

    def test_set_e_is_found_among_the_leading_option_statements(self):
        # `set -e` second: the prefix goes in front of it and must not hide it.
        out = self.out("cd x; set -e; pytest -q 2>&1 | tail -5; echo done")
        self.assertEqual(out["permissionDecision"], "deny")


if __name__ == "__main__":
    unittest.main()
