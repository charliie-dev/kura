"""Fixtures for hooks/outbound_post_gate.py, run by `mise run test`.

Every case runs the gate through hooks/_kura_run.py as Claude Code, in advisory gate mode as
plugin.toml registers it. The owners and terms below are made up; real ones live only in the
user's own config file.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

# Running the gate must not leave __pycache__ beside it in hooks/.
sys.dont_write_bytecode = True

HOOKS = Path(__file__).resolve().parents[1] / "hooks"
RUNNER = HOOKS / "_kura_run.py"
GATE = HOOKS / "outbound_post_gate.py"
CONFIG = 'own_owners = ["me", "My-Org"]\nprivate_terms = ["acme-internal", "secretproj-", "x"]\n'


class Gate(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(os.path.realpath(tmp.name))
        self.state = self.tmp / "state"
        self.config = self.tmp / "terms.toml"
        self.config.write_text(CONFIG)
        self.cwd = self.tmp / "work"
        self.cwd.mkdir()
        # Built from scratch, so KURA_AGENT, GROK_PLUGIN_ROOT and PLUGIN_ROOT never reach the runner.
        self.env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.tmp / "home"),
            "OUTBOUND_POST_GATE_STATE_DIR": str(self.state),
            "OUTBOUND_POST_GATE_CONFIG": str(self.config),
        }

    def run_gate(self, payload, env=None, agent_env=None):
        r = subprocess.run(
            [sys.executable, "-IS", str(RUNNER), "--gate", "advisory", GATE.name],
            input=payload if isinstance(payload, str) else json.dumps(payload),
            capture_output=True,
            text=True,
            env={**self.env, **(env or {}), **(agent_env or {})},
            timeout=20,
            check=False,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)["hookSpecificOutput"] if r.stdout.strip() else None

    def bash(self, command, cwd=None, **kw):
        payload = {
            "session_id": "s",
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": command},
            "cwd": str(cwd or self.cwd),
        }
        return self.run_gate(payload, **kw)

    def repo(self, name, **remotes):
        """A git repository under the temp dir with the given remotes (name -> owner/repo)."""
        path = self.tmp / name
        path.mkdir()
        git = ["git", "-c", "init.defaultBranch=main", "-C", str(path)]
        subprocess.run([*git, "init", "-q"], check=True, capture_output=True, env=self.env)
        for remote, slug in remotes.items():
            url = f"https://github.com/{slug}.git"
            subprocess.run([*git, "remote", "add", remote, url], check=True, capture_output=True, env=self.env)
        return path

    def assertAsks(self, command, *needles, **kw):
        out = self.bash(command, **kw)
        self.assertIsNotNone(out, command)
        self.assertEqual(out["permissionDecision"], "ask", command)
        for needle in needles:
            self.assertIn(needle, out["permissionDecisionReason"], command)
        return out["permissionDecisionReason"]

    def assertDenied(self, command, *needles, **kw):
        out = self.bash(command, **kw)
        self.assertIsNotNone(out, command)
        self.assertEqual(out["permissionDecision"], "deny", command)
        for needle in ("[outbound-post-gate]", "--body-file", *needles):
            self.assertIn(needle, out["permissionDecisionReason"], command)

    def assertPasses(self, command, **kw):
        self.assertIsNone(self.bash(command, **kw), command)

    # ---- known-good ------------------------------------------------------------------------

    def test_posts_to_own_owners_pass_whatever_they_say(self):
        for command in (
            "gh issue create -R me/tool --title 'acme-internal cleanup' --body 'see secretproj-api'",
            "gh pr comment 12 --repo my-org/app --body 'acme-internal'",
            "gh api -X POST repos/My-Org/app/issues -f title='acme-internal'",
            "gh issue comment https://github.com/me/tool/issues/3 --body acme-internal",
        ):
            self.assertPasses(command)
        own = self.repo("own", origin="me/tool", backup="my-org/tool")
        self.assertPasses("gh pr create --title 'acme-internal' --body \"$(cat notes.md)\"", cwd=own)

    def test_outside_posts_without_a_private_term_pass(self):
        for command in (
            "gh issue create -R upstream/proj --title 'crash on start' --body 'steps to reproduce'",
            "gh pr review 5 -R upstream/proj --approve",
            "gh issue close 7 -R upstream/proj",
            "gh api --method PATCH repos/upstream/proj/issues/1 -f body='fixed in 1.2'",
        ):
            self.assertPasses(command)

    def test_commands_that_post_nothing_pass(self):
        for command in (
            "gh pr view 5 -R upstream/proj --json body",
            "gh issue list -R upstream/proj --search acme-internal",
            "gh api repos/upstream/proj/issues -f state=open -X GET",
            "gh issue create -R upstream/proj --title acme-internal --web",
            "gh api graphql -f query='mutation { addComment(input: {body: \"acme-internal\"}) { clientMutationId } }'",
            "echo 'gh issue create -R upstream/proj --body acme-internal'",
            "git log --grep 'gh issue create acme-internal'",
            "ls acme-internal && pwd",
        ):
            self.assertPasses(command)

    # ---- known-bad -------------------------------------------------------------------------

    def test_a_private_term_in_an_outside_post_asks(self):
        for command in (
            "gh issue create -R upstream/proj --title 'bug' --body 'seen in acme-internal builds'",
            "gh issue comment https://github.com/upstream/proj/issues/3 --body 'our secretproj-api hits this'",
            "gh pr review 5 -R github.com/upstream/proj --comment --body 'ACME-Internal'",
            "gh api -X POST repos/upstream/proj/issues/1/comments -f body='from secretproj-web'",
            "gh api repos/upstream/proj/issues -F title='acme-internal'",
            "gh release create v1 -R upstream/proj --notes 'built for acme-internal'",
            "cd /tmp && GH_PAGER= command gh issue create -R upstream/proj -b 'acme-internal'",
        ):
            reason = self.assertAsks(command, "[outbound-post-gate]", "不是你自己的 owner")
            self.assertTrue("acme-internal" in reason or "secretproj-" in reason, reason)

    def test_text_in_files_heredocs_and_gists_is_read(self):
        body = self.cwd / "body.md"
        body.write_text("Hello,\nwe run this inside Acme-Internal.\n")
        self.assertAsks("gh issue create -R upstream/proj --title bug --body-file body.md", "acme-internal")
        self.assertAsks(f"gh issue create -R upstream/proj --title bug -F {body}", "acme-internal")
        self.assertAsks("gh api repos/upstream/proj/issues -f title=bug -F body=@body.md", "acme-internal")
        self.assertAsks("gh gist create body.md -d 'notes'", "gist", "acme-internal")
        self.assertAsks(
            "gh issue comment 9 -R upstream/proj --body-file - <<'EOF'\nline one; then secretproj-api\nEOF",
            "secretproj-",
        )
        clean = self.cwd / "clean.md"
        clean.write_text("nothing private here\n")
        self.assertPasses("gh issue create -R upstream/proj --title bug --body-file clean.md")
        self.assertPasses("gh gist create clean.md -d 'notes'")

    def test_the_cwd_repository_decides_when_no_repo_is_named(self):
        fork = self.repo("fork", origin="me/proj", upstream="upstream/proj")
        self.assertAsks("gh pr create --title 'fix' --body 'for acme-internal'", "upstream", cwd=fork)
        self.assertPasses("gh pr create --title 'fix' --body 'plain text'", cwd=fork)
        self.assertAsks(
            "gh api -X POST repos/{owner}/{repo}/issues -f title='acme-internal'", "upstream", cwd=fork
        )
        # Not a repository: the target is unknown, and a term still asks.
        self.assertAsks("gh issue create --title 'acme-internal'", "判不出是不是你自己的 owner")
        self.assertPasses("gh issue create --title 'plain'")

    # ---- boundary --------------------------------------------------------------------------

    def test_only_the_gh_clause_is_searched(self):
        self.assertPasses("cd ~/src/acme-internal && gh issue create -R upstream/proj --title bug --body text")
        self.assertPasses("echo acme-internal; gh issue create -R upstream/proj --title bug --body text")
        self.assertAsks("echo ok; gh issue create -R upstream/proj --title bug --body acme-internal")
        self.assertAsks("echo ok\ngh issue create -R upstream/proj --title bug --body acme-internal")

    def test_terms_shorter_than_three_characters_are_ignored(self):
        self.assertPasses("gh issue create -R upstream/proj --title 'x marks the spot' --body 'x'")

    def test_text_that_cannot_be_read_is_denied_for_a_known_outside_target(self):
        for command in (
            'gh issue create -R upstream/proj --title bug --body "$BODY"',
            'gh issue create -R upstream/proj --title "$TITLE" --body text',
            'gh issue create -R upstream/proj --title bug --body "$(cat body.md)"',
            "gh issue create -R upstream/proj --title bug --body $(cat body.md)",
            "cat body.md | gh issue comment 3 -R upstream/proj --body-file -",
            "gh issue create -R upstream/proj --title bug --body-file missing.md",
            'gh issue create -R upstream/proj --title bug --body-file "$TMPDIR/never-written.md"',
            "gh pr create -R upstream/proj --fill",
            'gh api -X POST repos/upstream/proj/issues -f title=bug -f body="$BODY"',
            "gh gist create missing.md",
        ):
            self.assertDenied(command, "讀不到")

    def test_unreadable_text_passes_for_own_or_unknown_targets(self):
        for command in (
            'gh issue create -R me/tool --title bug --body "$BODY"',
            "gh pr create -R my-org/app --fill",
            "cat body.md | gh issue comment 3 -R me/tool --body-file -",
            # The owner cannot be told: neither ask nor deny without a term.
            'gh issue comment 3 -R "$REPO" --body "$BODY"',
            'gh api -X PUT "$R/actions/permissions" -F enabled=true',
            'gh issue create --title bug --body "$BODY"',
        ):
            self.assertPasses(command)

    def test_an_expansion_outside_the_text_is_not_unreadable(self):
        for command in (
            'gh pr merge 3 -R upstream/proj --merge --match-head-commit "$(git rev-parse HEAD)"',
            "gh pr close 10 -R upstream/proj --comment 'use `foo --bar` instead'",
            "gh issue comment \"$N\" -R upstream/proj --body 'plain text'",
        ):
            self.assertPasses(command)

    def test_the_owner_is_known_when_only_the_repository_name_is_a_variable(self):
        self.assertPasses('gh pr merge "$n" -R me/$r --body acme-internal')
        self.assertPasses('gh pr comment 5 -R "my-org/${s%%:*}" --body "$BODY"')
        self.assertAsks('gh pr comment 5 -R upstream/$r --body acme-internal', "upstream")
        self.assertDenied('gh pr comment 5 -R upstream/$r --body "$BODY"')

    def test_a_variable_set_to_a_literal_in_the_same_command_is_followed(self):
        (self.cwd / "body.md").write_text("we run this inside acme-internal\n")
        (self.cwd / "clean.md").write_text("nothing private\n")
        d = self.cwd
        self.assertAsks(f'D={d}; gh pr edit 3 -R upstream/proj --body-file "$D/body.md"', "acme-internal")
        self.assertAsks(f'set -e\nD={d}\ngh pr edit 3 -R upstream/proj --body-file "${{D}}/body.md"', "acme-internal")
        self.assertPasses(f'D={d}; gh pr edit 3 -R upstream/proj --body-file "$D/clean.md"')
        self.assertAsks("B='seen in acme-internal'; gh issue create -R upstream/proj --title bug --body \"$B\"", "acme-internal")
        self.assertPasses("B='plain text'; gh issue create -R upstream/proj --title bug --body \"$B\"")
        # Set by a command, not a literal: still unreadable.
        self.assertDenied('f=$(mktemp); gh issue create -R upstream/proj --title bug --body-file "$f"')
        self.assertDenied('B="$(cat x)"; gh issue create -R upstream/proj --title bug --body "$B"')

    def test_a_body_file_written_by_the_same_command_is_read_from_its_heredoc(self):
        written = (
            "cat > \"$TMPDIR/pr-body.md\" <<'EOF'\n## Summary\n{}\nEOF\n"
            'gh pr create -R upstream/proj --title fix --body-file "$TMPDIR/pr-body.md"'
        )
        self.assertPasses(written.format("plain text"), env={"TMPDIR": str(self.tmp / "no-such-dir")})
        self.assertAsks(written.format("built for acme-internal"), "acme-internal", env={"TMPDIR": str(self.tmp / "no-such-dir")})
        resolved = self.tmp / "resolved"
        resolved.mkdir()
        (resolved / "pr-body.md").write_text("mentions secretproj-api\n")
        self.assertAsks(
            'gh pr create -R upstream/proj --title fix --body-file "$TMPDIR/pr-body.md"',
            "secretproj-",
            env={"TMPDIR": str(resolved)},
        )

    def test_an_unparsable_command_is_searched_whole(self):
        self.assertAsks("gh issue create -R upstream/proj --body 'acme-internal", "解析不了")
        self.assertPasses("gh issue create -R upstream/proj --body 'plain")
        self.assertPasses("gh issue create -R me/tool --body 'acme-internal")

    # ---- own lifecycle ---------------------------------------------------------------------

    def test_without_a_config_file_the_gate_does_nothing(self):
        self.config.unlink()
        self.assertPasses("gh issue create -R upstream/proj --title bug --body acme-internal")

    def test_a_broken_config_asks_on_gh_posts_only(self):
        for text in ("own_owners = [", "own_owners = 'me'\nprivate_terms = []\n", "private_terms = [1, 2]\n"):
            self.config.write_text(text)
            self.assertAsks("gh issue create -R upstream/proj --title bug --body text", "設定檔")
            self.assertPasses("gh pr view 5 -R upstream/proj")
            self.assertPasses("ls -la")

    def test_no_terms_means_nothing_to_check(self):
        self.config.write_text('own_owners = ["me"]\nprivate_terms = []\n')
        self.assertPasses('gh issue create -R upstream/proj --title bug --body "$BODY"')
        self.assertPasses("gh issue create -R upstream/proj --title bug --body acme-internal")

    def test_sentinel_and_env_disable(self):
        command = "gh issue create -R upstream/proj --title bug --body acme-internal"
        self.assertAsks(command)
        self.assertPasses(command, env={"OUTBOUND_POST_GATE_DISABLE": "1"})
        self.state.mkdir(exist_ok=True)
        (self.state / "outbound-post-gate.disabled").touch()
        self.assertPasses(command)

    def test_undecidable_input_passes(self):
        self.assertIsNone(self.run_gate("not json"))
        self.assertIsNone(self.run_gate({"tool_name": "Bash", "tool_input": "gh issue create"}))
        self.assertIsNone(self.run_gate({"tool_name": "Read", "tool_input": {"command": "gh issue create --body acme-internal"}}))

    def test_codex_has_no_ask_so_a_term_hit_passes_there_but_a_deny_holds(self):
        codex = {"KURA_AGENT": "codex"}
        self.assertIsNone(
            self.bash("gh issue create -R upstream/proj --title bug --body acme-internal", agent_env=codex)
        )
        out = self.bash('gh issue create -R upstream/proj --title bug --body "$BODY"', agent_env=codex)
        self.assertEqual(out["permissionDecision"], "deny")

    # ---- audit log -------------------------------------------------------------------------

    def test_asks_and_denies_are_audited_without_the_text(self):
        self.assertAsks("gh issue create -R upstream/proj --title bug --body 'acme-internal and more'")
        self.assertDenied('gh issue create -R upstream/proj --title bug --body "$BODY"')
        self.assertPasses("gh issue create -R upstream/proj --title bug --body plain")
        rows = [json.loads(line) for line in (self.state / "outbound-post-gate.jsonl").read_text().splitlines()]
        self.assertEqual([r["reason"] for r in rows], ["terms", "unreadable"])
        self.assertEqual(rows[0]["target"], "upstream/proj")
        self.assertEqual(rows[0]["matched"], 1)
        self.assertNotIn("acme-internal", json.dumps(rows))

    def test_a_linked_or_fifo_log_is_refused_and_does_not_hang(self):
        command = "gh issue create -R upstream/proj --title bug --body acme-internal"
        self.state.mkdir()
        log = self.state / "outbound-post-gate.jsonl"
        elsewhere = self.tmp / "elsewhere.txt"
        elsewhere.write_text("keep\n")
        log.symlink_to(elsewhere)
        self.assertAsks(command)
        self.assertEqual(elsewhere.read_text(), "keep\n")
        log.unlink()
        os.link(elsewhere, log)
        self.assertAsks(command)
        self.assertEqual(elsewhere.read_text(), "keep\n")
        log.unlink()
        os.mkfifo(log)
        self.assertAsks(command)


if __name__ == "__main__":
    unittest.main()
