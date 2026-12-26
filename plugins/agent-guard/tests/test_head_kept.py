"""A discard that moves the branch keeps the old head reachable (hooks/pre_tool_use.py: snapshot)."""

from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from agent_guard_fixture import Fixture, setUpModule, tearDownModule  # noqa: E402,F401
import agent_guard_fixture as fx  # noqa: E402


class Base(Fixture):
    def git(self, repo, *args, check=True):
        return subprocess.run(
            [fx.GIT, "-C", str(repo), *args],
            capture_output=True,
            text=True,
            env={**self.env, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"},
            check=check,
        )

    def repo(self, path, dirty=True):
        path.mkdir(parents=True)
        self.git(path, "init", "-q")
        for key, value in (("user.email", "t@example.invalid"), ("user.name", "t")):
            self.git(path, "config", key, value)
        (path / "a.txt").write_text("one\n")
        self.git(path, "add", ".")
        self.git(path, "commit", "-q", "-m", "init")
        if dirty:
            (path / "a.txt").write_text("two\n")
        return path

    def snapshots(self, repo):
        listed = self.git(repo, "for-each-ref", "--format=%(refname) %(objectname)", "refs/agent-safety")
        return [line.split() for line in listed.stdout.splitlines()]


class HeadIsKept(Base):
    """S2: a discard that moves the branch keeps the old HEAD reachable."""

    def second_commit(self, repo):
        (repo / "a.txt").write_text("unpushed\n")
        self.git(repo, "commit", "-qam", "unpushed")
        return self.git(repo, "rev-parse", "HEAD").stdout.strip()

    def reachable(self, repo, commit):
        refs = [r[0] for r in self.snapshots(repo)]
        return any(
            self.git(repo, "merge-base", "--is-ancestor", commit, ref, check=False).returncode == 0
            for ref in refs
        )

    def test_clean_reset_to_another_commit_saves_head(self):
        repo = self.repo(self.root / "clone", dirty=False)
        before = self.git(repo, "rev-parse", "HEAD").stdout.strip()
        unpushed = self.second_commit(repo)
        self.assertIsNone(self.decision(f"git reset --hard {before}", cwd=repo))
        refs = dict(self.snapshots(repo))
        (name,) = [n for n in refs if n.endswith("-head")]
        self.assertEqual(refs[name], unpushed)
        self.assertTrue(self.reachable(repo, unpushed))
        log = (self.root / "state/agent-guard/snapshots.log").read_text()
        self.assertIn(f"{name} {unpushed} before git reset --hard (HEAD)", log)

    def test_dirty_reset_keeps_head_as_the_stash_parent(self):
        repo = self.repo(self.root / "clone", dirty=False)
        before = self.git(repo, "rev-parse", "HEAD").stdout.strip()
        unpushed = self.second_commit(repo)
        (repo / "a.txt").write_text("dirty\n")
        self.assertIsNone(self.decision(f"git reset --hard {before}", cwd=repo))
        self.assertEqual([n for n, _ in self.snapshots(repo) if n.endswith("-head")], [])
        self.assertTrue(self.reachable(repo, unpushed))

    def stale_branch(self, name, dirty=False):
        """On `feature`, with the default branch holding an unpushed commit."""
        repo = self.repo(self.root / name, dirty=False)
        default = self.git(repo, "symbolic-ref", "--short", "HEAD").stdout.strip()
        before = self.git(repo, "rev-parse", "HEAD").stdout.strip()
        unpushed = self.second_commit(repo)
        self.git(repo, "switch", "-q", "-c", "feature", before)
        if dirty:
            (repo / "a.txt").write_text("dirty\n")
        return repo, default, before, unpushed

    def test_a_branch_name_attached_to_the_option_is_read_whole(self):
        for serial, command in enumerate((
            "git switch -f -Cfix/x-1.0 {b}", "git switch -fCfix/x-1.0 {b}",
            "git checkout -f -Bfix/x-1.0 {b}", "git checkout -fBfix/x-1.0 {b}",
        )):
            with self.subTest(command=command):
                repo, default, before, unpushed = self.stale_branch(f"attached-{serial}", dirty=True)
                self.git(repo, "branch", "fix/x-1.0", default)
                self.assertIsNone(self.decision(command.format(b=before), cwd=repo))
                self.assertTrue(self.reachable(repo, unpushed))
                self.assertTrue(any("-branch-" in n for n, _ in self.snapshots(repo)))
        # Without -f it is no discard, whatever letters the name holds.
        repo, default, before, unpushed = self.stale_branch("attached-no-force", dirty=True)
        self.assertIsNone(self.decision(f"git switch -Cfeature {before}", cwd=repo))
        self.assertEqual(self.snapshots(repo), [])

    def test_every_named_branch_is_saved(self):
        repo, default, before, first = self.stale_branch("several")
        self.git(repo, "switch", "-q", "-c", "dev")
        (repo / "a.txt").write_text("another\n")
        self.git(repo, "commit", "-qam", "on dev")
        second = self.git(repo, "rev-parse", "HEAD").stdout.strip()
        self.git(repo, "switch", "-q", "feature")
        command = f"for b in {default} dev; do git switch -q $b && git reset -q --hard {before}; done"
        self.assertIsNone(self.decision(command, cwd=repo))
        self.assertTrue(self.reachable(repo, first) and self.reachable(repo, second))

    def test_an_earlier_discard_does_not_stand_in_for_one_that_moves_a_branch(self):
        repo, default, before, unpushed = self.stale_branch("twice")
        command = f"git reset --hard && git checkout {default} && git reset --hard {before}"
        self.assertIsNone(self.decision(command, cwd=repo))
        self.assertTrue(self.reachable(repo, unpushed))

    def test_reset_of_another_existing_branch_keeps_its_commits(self):
        serial = 0
        for dirty in (False, True):
            for template in (
                "git checkout {d} && git reset --hard {b}",
                "git switch -f -C {d} {b}",
                "git switch -f --force-create {d} {b}",
                "git switch -fC {d} {b}",
                "git switch -f --force-create={d} {b}",
                "git switch -f -C{d} {b}",
                "git checkout -f -B {d} {b}",
                "git checkout -fB {d} {b}",
                "git checkout -f -B{d} {b}",
                "git checkout --force -B {d} {b}",
                'git checkout {d} && git reset --hard "$BASE"',
            ):
                serial += 1
                with self.subTest(template=template, dirty=dirty):
                    repo, default, before, unpushed = self.stale_branch(f"clone-{serial}", dirty)
                    command = template.format(d=default, b=before)
                    self.assertIsNone(self.decision(command, cwd=repo))
                    self.assertTrue(self.reachable(repo, unpushed))
                    names = [n for n, _ in self.snapshots(repo)]
                    self.assertTrue(any("-branch-" in n for n in names), names)
                    log = (self.root / "state/agent-guard/snapshots.log").read_text()
                    self.assertIn(f"({'branch ' + default})", log)

    def test_a_branch_that_shares_its_name_with_a_tag_is_saved(self):
        repo, default, before, unpushed = self.stale_branch("tagged")
        self.git(repo, "tag", default, before)
        self.assertIsNone(self.decision(f"git switch -f -C {default} {before}", cwd=repo))
        self.assertTrue(self.reachable(repo, unpushed))

    def test_branches_the_command_does_not_name_are_not_saved(self):
        repo, default, before, unpushed = self.stale_branch("unnamed")
        self.assertIsNone(self.decision(f"git switch -f -C feature2 {before}", cwd=repo))
        self.assertEqual([n for n, _ in self.snapshots(repo) if "-branch-" in n], [])
        self.assertFalse(self.reachable(repo, unpushed))

    def test_checkout_force_create_without_force_is_no_discard(self):
        repo, default, before, unpushed = self.stale_branch("noforce", dirty=True)
        for command in (f"git checkout -B {default} {before}", f"git checkout -Bfix {before}", f"git checkout -bfix {before}"):
            with self.subTest(command=command):
                self.assertIsNone(self.decision(command, cwd=repo))
                self.assertEqual(self.snapshots(repo), [])
        self.assertIsNone(self.decision('git -C "$d" checkout -Bfix origin/main', cwd=repo))

    def test_a_path_that_looks_like_an_option_is_a_path_after_two_dashes(self):
        repo = self.repo(self.root / "dashed", dirty=False)
        (repo / "-backup").write_text("one\n")
        self.git(repo, "add", "--", "-backup")
        self.git(repo, "commit", "-q", "-m", "dashed")
        (repo / "-backup").write_text("two\n")
        self.assertIsNone(self.decision("git checkout -- -backup", cwd=repo))
        self.assertEqual(len(self.snapshots(repo)), 1)

    def test_checkout_with_force_is_a_discard_in_every_spelling(self):
        for serial, command in enumerate(("git checkout -qf", "git checkout -f -b new HEAD", "git checkout -fb new")):
            with self.subTest(command=command):
                repo = self.repo(self.root / f"force-{serial}")
                self.assertIsNone(self.decision(command, cwd=repo))
                self.assertEqual(len(self.snapshots(repo)), 1)

    def test_discards_that_leave_the_branch_alone_save_no_head(self):
        repo = self.repo(self.root / "clone", dirty=False)
        for command in ("git reset --hard", "git reset --hard HEAD", "git switch -f -", "git checkout -f ."):
            with self.subTest(command=command):
                self.assertIsNone(self.decision(command, cwd=repo))
        self.assertEqual(self.snapshots(repo), [])


if __name__ == "__main__":
    unittest.main()
