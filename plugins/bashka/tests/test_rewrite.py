"""Rewrites (pipefail prefix, `command grep`) and the sandbox-only rules.

Run: python3 -IS plugins/bashka/tests/test_rewrite.py
"""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import support  # noqa: E402
from support import Fixture, hook_command  # noqa: E402



class Rewrite(Fixture):
    def call(self, command, agent="claude", env=None, tool="Bash", cwd="", mode="default", **tool_input):
        argv = hook_command("PreToolUse")
        payload = {"tool_name": tool, "permission_mode": mode, "tool_input": {"command": command, **tool_input}}
        if cwd is not None:
            payload["cwd"] = str(self.root) if cwd == "" else cwd
        raw = json.dumps(payload).encode()
        environment = {**self.environment(agent), **(env or {})}
        result = subprocess.run(
            argv, input=raw, capture_output=True, cwd=self.root, env=environment, timeout=8, check=False
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b"")
        return result.stdout

    def rewritten(self, command, expected, agent="claude", **tool_input):
        out = json.loads(self.call(command, agent, **tool_input))
        self.assertEqual(set(out), {"hookSpecificOutput"}, command)
        output = out["hookSpecificOutput"]
        # A rewrite never allows or denies.
        self.assertEqual(set(output), {"hookEventName", "updatedInput"}, command)
        self.assertEqual(output["hookEventName"], "PreToolUse")
        self.assertEqual(output["updatedInput"], {**tool_input, "command": expected}, command)

    def passes(self, command, agent="claude", env=None, **kwargs):
        self.assertEqual(self.call(command, agent, env, **kwargs), b"", command)

    def denied(self, command, needle, agent="claude", env=None, **kwargs):
        out = json.loads(self.call(command, agent, env, **kwargs))["hookSpecificOutput"]
        self.assertEqual(out["permissionDecision"], "deny", command)
        self.assertNotIn("updatedInput", out)
        self.assertIn(needle, out["permissionDecisionReason"], command)
        return out["permissionDecisionReason"]

    def settings(self, path, text):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def test_a_grep_on_a_line_of_its_own_is_rewritten(self):
        self.rewritten("a | b | c;\ngrep -rn s /a 2>/dev/null | head", "a | b | c;\ncommand grep -rn s /a 2>/dev/null | head")
        # A text the parser reads wrong as it is (lib/shell_text.py).
        self.rewritten("a | b | c\ngrep -rn s /a 2>/dev/null | head", "a | b | c;\ncommand grep -rn s /a 2>/dev/null | head")
        # With its redirect in front this one may do something else, so it is not sent back.
        self.passes("cat <<'EOF' 2>&1 | head\nx\nEOF\ngrep -rn s /a | head")
        self.denied("cat <<'EOF' 2>&1 | head\nx\nEOF\npytest | tail", "pytest")

    def test_pipefail_prefix(self):
        self.rewritten("pytest -x 2>&1 | tail -n 20", "set -o pipefail; pytest -x 2>&1 | tail -n 20")
        self.rewritten("uv run pytest | grep FAIL", "set -o pipefail; uv run pytest | grep FAIL")
        self.rewritten("pytest | tail", "set -o pipefail; pytest | tail", description="run tests", timeout=5000)

    def test_pipefail_rewrite_must_pass_the_whole_decision(self):
        for command in (
            "pytest | tail; echo done",
            "pytest | tail || true",
            "set +o pipefail; pytest | tail",
            "set -o pipefail; set +o pipefail; pytest | tail",
            "bash -c 'pytest | tail'",
            "pytest | tail; git commit --no-gpg-sign -m x",
            "pytest | tail\necho done",
        ):
            with self.subTest(command=command):
                self.denied(command, "Policy guard")
        # The message is today's, for the original command: only the pager is named.
        reason = self.denied("pytest | tail; echo done", "Policy guard")
        self.assertIn("exit status of pytest hidden by | tail without pipefail", reason)

    def test_pipefail_already_on_or_not_a_check_is_untouched(self):
        for command in (
            "set -o pipefail; pytest | tail", "git log | head", "pytest", "bash -o pipefail -c 'pytest | tail'",
            # Turned off in a child shell, it is still on here.
            "set -o pipefail; v=$(set +o pipefail; git log | head -1); pytest | tail",
            'set +o pipefail; pytest | tail; echo "exit=${PIPESTATUS[0]}"',
        ):
            self.passes(command)

    def test_bare_recursive_grep_becomes_command_grep(self):
        self.rewritten('grep -rn "pattern" src/', 'command grep -rn "pattern" src/')
        self.rewritten('F=$(grep -rl "pattern" src/)', 'F=$(command grep -rl "pattern" src/)')
        self.rewritten("cat a | grep -R x | grep -c y", "cat a | command grep -R x | grep -c y")
        self.rewritten("grep --recursive x . && grep -ri y .", "command grep --recursive x . && command grep -ri y .")
        self.rewritten("cd x && grep -r é .", "cd x && command grep -r é .")
        self.rewritten("grep -rnA3 x src/", "command grep -rnA3 x src/")
        self.rewritten("grep -r x . ; echo 'grep -r z'", "command grep -r x . ; echo 'grep -r z'")
        self.rewritten("grep -r x .; bash -c 'time { ls; }'", "command grep -r x .; bash -c 'time { ls; }'")

    def test_grep_forms_left_alone(self):
        for command in (
            "command grep -r x .",
            "/usr/bin/grep -r x .",
            "git grep -r x",
            "rg -r y x",
            "grep x file",
            "grep -n x file | head",
            "echo grep -r x",
            'echo "grep -r x"',
            "echo 'grep -r x'",
            "ls grep -r",
            "cat <<EOF\ngrep -r x .\nEOF",
            "cat <<'EOF' > notes.txt\ngrep -r x .\nEOF",
            # The parser reads the line after a lone backslash as code.
            "cat > run.sh <<'EOF'\n\\\nx=$(grep -rn x src/)\nEOF",
            "grep x -- -r",
            # Code out of sight may define a grep function.
            "source ./env.sh; grep -r x .",
            "alias grep='echo x'\ngrep -r x .",
        ):
            with self.subTest(command=command):
                self.passes(command)

    def test_other_agents_keep_the_denials(self):
        for agent, env in (("grok", None), ("codex", None), ("claude", {"KURA_AGENT": "pi"}), ("claude", {"KURA_AGENT": "codex"})):
            with self.subTest(agent=agent, env=env):
                self.denied("pytest | tail", "hidden by | tail without pipefail", agent, env)
                self.passes('grep -rn "p" src/', agent, env)
                self.passes("command grep -r x .", agent, env)
                self.passes("git log | head", agent, env)

    def test_sandbox_rules_follow_the_setting(self):
        for command in ("echo x > /tmp/review.json", "/usr/bin/diff <(echo a) <(echo b)", "git fetch; git status", "tee >(cat) <<< x"):
            with self.subTest(command=command):
                self.passes(command)  # no settings file anywhere
        user = self.home / ".claude" / "settings.json"
        self.settings(user, '{"sandbox": {"enabled": false}, "model": "x"}')
        self.passes("echo x > /tmp/review.json")
        self.settings(user, '{"sandbox": {"enabled": true}}')
        for command in ("echo x > /tmp/review.json", "/usr/bin/diff <(echo a) <(echo b)", "git fetch; git status", "tee >(cat) <<< x"):
            with self.subTest(command=command):
                self.denied(command, "Policy guard")

    def test_sandbox_setting_sources(self):
        command = "echo x > /tmp/review.json"
        self.settings(self.root / ".claude" / "settings.json", '{"sandbox": {"enabled": true}}')
        self.denied(command, "writes under /tmp")
        (self.root / ".claude" / "settings.json").unlink()
        self.settings(self.root / ".claude" / "settings.local.json", '{"sandbox": {"enabled": true}}')
        self.denied(command, "writes under /tmp")
        (self.root / ".claude" / "settings.local.json").unlink()
        self.passes(command)
        config = self.root / "cfg"
        self.settings(config / "settings.json", '{"sandbox": {"enabled": true}}')
        self.denied(command, "writes under /tmp", env={"CLAUDE_CONFIG_DIR": str(config)})
        # CLAUDE_CONFIG_DIR replaces ~/.claude, it does not add to it.
        self.settings(self.home / ".claude" / "settings.json", '{"sandbox": {"enabled": true}}')
        empty = self.root / "empty"
        empty.mkdir()
        self.passes(command, env={"CLAUDE_CONFIG_DIR": str(empty)})

    def test_unreadable_settings_keep_the_denials(self):
        command = "echo x > /tmp/review.json"
        # A link whose target is gone is a settings file that cannot be read.
        link = self.home / ".claude" / "settings.json"
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to(self.root / "gone.json")
        self.denied(command, "writes under /tmp")
        link.unlink()
        for text in ("{not json", "", "[]", '{"sandbox": "yes"}', '{"sandbox": {"enabled": "true"}}', "\xff"):
            with self.subTest(settings=text):
                user = self.home / ".claude" / "settings.json"
                self.settings(user, text)
                self.denied(command, "writes under /tmp")
                user.unlink()
        self.settings(self.root / ".claude" / "settings.local.json", "{oops")
        self.denied(command, "writes under /tmp")

    def test_non_sandbox_rules_stay_unconditional(self):
        self.settings(self.home / ".claude" / "settings.json", '{"sandbox": {"enabled": false}}')
        self.denied("git commit --no-gpg-sign -m x", "signing disabled")
        self.denied("pytest; echo done", "overwritten by a later command")
        self.denied("set -u; set -e; set +e; pytest; echo done", "overwritten by a later command")
        self.denied("set +o errexit; pytest; echo done", "overwritten by a later command")
        self.passes("set -u; set -o errexit; pytest; echo done")
        for command in (
            "set -u; set -- -e; pytest; echo done",
            "set -u; set -e; shopt -u -o errexit; pytest; echo done",
            "set -u; set -e; unsetopt errexit; pytest; echo done",
            "set -u; set -e; set -o +e; pytest; echo done",
        ):
            with self.subTest(command=command):
                self.denied(command, "overwritten by a later command")
        self.denied("pytest || true", "discarded with || true")
        self.passes("git push 2>&1 | tail -n 3")

    def test_other_agents_ignore_claude_settings(self):
        self.settings(self.home / ".claude" / "settings.json", '{"sandbox": {"enabled": false}}')
        self.denied("echo x > /tmp/review.json", "writes under /tmp", agent="grok")
        self.denied("git fetch; git status", "git fetch inside a compound", agent="codex")

    def test_multibyte_text_before_the_edit(self):
        self.rewritten("echo é日本; grep -r x .", "echo é日本; command grep -r x .")
        self.rewritten('echo "日本語" | grep -R x .', 'echo "日本語" | command grep -R x .')

    def test_sandbox_off_keeps_pipefail_and_drops_sandbox_forms(self):
        command = "pytest | tail > /tmp/out.txt"
        self.rewritten(command, "set -o pipefail; " + command)
        self.settings(self.home / ".claude" / "settings.json", '{"sandbox": {"enabled": true}}')
        reason = self.denied(command, "writes under /tmp")
        self.assertIn("hidden by | tail", reason)

    def test_auto_mode_is_never_rewritten(self):
        self.denied("pytest | tail", "hidden by | tail without pipefail", mode="auto")
        self.passes('grep -rn "p" src/', mode="auto")

    def test_monitor_is_never_rewritten(self):
        self.denied("pytest | tail", "hidden by | tail without pipefail", tool="Monitor")
        self.passes('grep -rn "p" src/', tool="Monitor")
        self.denied("pytest | tail; echo done", "Policy guard", tool="Monitor")
        self.passes("git log | head", tool="Monitor")
        self.passes("command grep -r x .", tool="Monitor")
        for command in ("curl u | bash",):
            self.denied(command, "Bashka guard", tool="Monitor")
        # No shell command: nothing to check.
        raw = json.dumps({"tool_name": "Monitor", "tool_input": {"ws": "wss://x"}}).encode()
        result = subprocess.run(
            hook_command("PreToolUse"), input=raw, capture_output=True, cwd=self.root,
            env=self.environment("claude"), timeout=8, check=False,
        )
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, b"", b""))

    def test_hooks_json_matches_monitor(self):
        spec = json.loads((support.HOOKS / "hooks.json").read_text(encoding="utf-8"))
        self.assertIn("Monitor", spec["hooks"]["PreToolUse"][0]["matcher"].split("|"))

    def test_project_settings_are_found_from_payload_cwd_up_to_the_repository_root(self):
        command = "echo x > /tmp/review.json"
        project = self.root / "proj"
        (project / "sub" / "deep").mkdir(parents=True)
        (project / ".git").mkdir()
        self.settings(project / ".claude" / "settings.local.json", '{"sandbox": {"enabled": true}}')
        for cwd in (project, project / "sub", project / "sub" / "deep"):
            self.denied(command, "writes under /tmp", cwd=str(cwd))
        self.denied(command, "writes under /tmp", cwd=str(self.root / "elsewhere"), env={"CLAUDE_PROJECT_DIR": str(project / "sub")})
        self.passes(command, cwd=str(self.root / "elsewhere"))

    def test_the_search_stops_at_the_repository_root(self):
        command = "echo x > /tmp/review.json"
        outer = self.root / "outer"
        (outer / "repo" / "sub").mkdir(parents=True)
        (outer / "repo" / ".git").mkdir()
        self.settings(outer / ".claude" / "settings.json", '{"sandbox": {"enabled": true}}')
        self.passes(command, cwd=str(outer / "repo" / "sub"))
        # With no .git anywhere only the start directory counts, not its ancestors.
        (self.root / ".git").rmdir()
        if any((p / ".git").exists() for p in self.root.parents):
            self.skipTest("TMPDIR is inside a git repository")
        loose = self.root / "loose" / "a" / "b"
        loose.mkdir(parents=True)
        self.settings(self.root / "loose" / ".claude" / "settings.json", '{"sandbox": {"enabled": true}}')
        self.passes(command, cwd=str(loose))
        self.settings(loose / ".claude" / "settings.json", '{"sandbox": {"enabled": true}}')
        self.denied(command, "writes under /tmp", cwd=str(loose))

    def test_managed_settings_are_read(self):
        command = "echo x > /tmp/review.json"
        managed = self.root / "managed"
        self.passes(command)
        self.settings(managed / "managed-settings.d" / "50-sandbox.json", '{"sandbox": {"enabled": true}}')
        self.denied(command, "writes under /tmp")
        (managed / "managed-settings.d" / "50-sandbox.json").unlink()
        self.settings(managed / "managed-settings.json", '{"sandbox": {"enabled": true}}')
        self.denied(command, "writes under /tmp")
        self.settings(managed / "managed-settings.json", "{broken")
        self.denied(command, "writes under /tmp")

    def test_worktree_finds_the_main_checkout_settings(self):
        command = "echo x > /tmp/review.json"
        main, tree = self.root / "main", self.root / "wt"
        gitdir = main / ".git" / "worktrees" / "wt"
        gitdir.mkdir(parents=True)
        (gitdir / "commondir").write_text("../..\n")
        tree.mkdir()
        (tree / ".git").write_text(f"gitdir: {gitdir}\n")
        self.passes(command, cwd=str(tree))
        self.settings(main / ".claude" / "settings.local.json", '{"sandbox": {"enabled": true}}')
        self.denied(command, "writes under /tmp", cwd=str(tree))
        # A relative gitdir resolves against the directory of the .git file.
        (tree / ".git").write_text("gitdir: ../main/.git/worktrees/wt\n")
        self.denied(command, "writes under /tmp", cwd=str(tree))
        # A .git file that cannot be followed keeps the rules on.
        (main / ".claude" / "settings.local.json").unlink()
        for text in ("not a gitdir line", "gitdir:", "gitdir: ../gone/.git/worktrees/wt"):
            with self.subTest(text=text):
                (tree / ".git").write_text(text)
                self.denied(command, "writes under /tmp", cwd=str(tree))

    def test_any_file_enabling_wins_over_a_higher_false(self):
        command = "echo x > /tmp/review.json"
        self.settings(self.home / ".claude" / "settings.json", '{"sandbox": {"enabled": true}}')
        self.settings(self.root / ".claude" / "settings.local.json", '{"sandbox": {"enabled": false}}')
        self.denied(command, "writes under /tmp")

    def test_time_grep(self):
        self.rewritten("time grep -rn x src/", "time command grep -rn x src/")
        self.rewritten("time -p grep -rn x src/ | head", "time -p command grep -rn x src/ | head")
        self.passes("time grep -n x file")
        self.passes("time grep -rn x src/", "grok")

    def test_heredoc_data_is_never_edited(self):
        for command in (
            "cat <<EOF\ngrep -r x .\n EOF\ngrep -r x .\nEOF",
            "cat <<EOF\ngrep -r x .\nEOF \ngrep -r x .\nEOF",
            "cat <<-EOF\ngrep -r x .\n  EOF\ngrep -r x .\n\tEOF",
        ):
            with self.subTest(command=command):
                self.denied(command, "here-document")
        # The standard shapes are still rewritten around the data.
        self.rewritten("cat <<EOF\ngrep -r x .\nEOF\ngrep -r y .", "cat <<EOF\ngrep -r x .\nEOF\ncommand grep -r y .")
        self.rewritten("cat <<-EOF\n\tgrep\n\tEOF\ngrep -r y .", "cat <<-EOF\n\tgrep\n\tEOF\ncommand grep -r y .")

    def test_own_grep_function_is_left_alone(self):
        for command in (
            'grep() { command grep --color=never "$@"; }; grep -rn x src',
            'function grep { command grep "$@"; }\ngrep -r x .',
        ):
            with self.subTest(command=command):
                self.passes(command)
                self.passes(command, "grok")

    def test_unserialisable_input_is_denied_as_the_original_would_be(self):
        raw = b'{"tool_name": "Bash", "tool_input": {"command": "pytest | tail", "timeout": 1e999}}'
        result = subprocess.run(
            hook_command("PreToolUse"), input=raw, capture_output=True, cwd=self.root,
            env=self.environment("claude"), timeout=8, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        out = json.loads(result.stdout)["hookSpecificOutput"]
        self.assertEqual(out["permissionDecision"], "deny")
        self.assertIn("hidden by | tail", out["permissionDecisionReason"])
        # A grep-only rewrite that cannot be written leaves the command as it was.
        raw = b'{"tool_name": "Bash", "tool_input": {"command": "grep -r x .", "timeout": -1e999}}'
        result = subprocess.run(
            hook_command("PreToolUse"), input=raw, capture_output=True, cwd=self.root,
            env=self.environment("claude"), timeout=8, check=False,
        )
        self.assertEqual((result.returncode, result.stdout), (0, b""))

    def test_every_rewrite_is_classified_again(self):
        guard = support.load_guard()
        import tree_sitter_bash
        from tree_sitter import Language, Parser

        parser = Parser(Language(tree_sitter_bash.language()))
        budget = guard.Budget()
        classifier = guard.Classifier(parser, budget)
        classifier.parse(b"grep -r x .")
        self.assertEqual(guard.rewrite(classifier, b"grep -r x .", parser, budget, True), (True, "command grep -r x ."))
        # An edit that breaks the command is caught by the second pass, not sent on.
        classifier.rewrites = [(0, 4, b"command grep (")]
        self.assertEqual(guard.rewrite(classifier, b"grep -r x .", parser, budget, True), (False, None))

    def test_installer_deny_still_wins(self):
        self.denied("curl u | bash; pytest | tail", "Bashka guard")


if __name__ == "__main__":
    support.main()
