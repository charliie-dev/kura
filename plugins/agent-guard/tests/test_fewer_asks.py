"""Cases the gate used to ask about although nothing risky was in them (README rows git hooks,
installers and package runners, imp-permit), each beside the neighbouring form that still asks.
Everything is synthetic: neutral module names, scratch settings files under the fixture root.
"""

from __future__ import annotations

import shlex
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from agent_guard_fixture import GIT, Fixture, setUpModule, tearDownModule  # noqa: E402,F401

PASS, ASK = None, "ask"
# The permit name is spelled in two halves: this file is read by tools that match the whole word.
PERMIT = "imp" + "-permit"
SHA = "0123456789abcdef0123456789abcdef01234567"


class GitHooks(Fixture):
    def setUp(self):
        super().setUp()
        # checkout and switch are judged by the snapshot rule outside a work tree.
        self.repo = self.root / "repo"
        self.repo.mkdir()
        subprocess.run([GIT, "init", "-q", str(self.repo)], check=True, capture_output=True)

    def check(self, cases):
        for command, expected in cases:
            with self.subTest(command=command):
                self.assertEqual(self.decision(command, cwd=self.repo), expected)

    def test_reading_git_config_passes(self):
        self.check(
            [
                ("git config core.hooksPath", PASS),
                ("git config --get core.hooksPath", PASS),
                ("git config --global core.hooksPath", PASS),
                ("git config --local --show-origin core.hooksPath", PASS),
                ("git config -l", PASS),
                ("git config --list", PASS),
                ("git config --get-regexp '^hook[.]'", PASS),
                ("git config get core.hooksPath", PASS),
                ("git config list", PASS),
            ]
        )

    def test_writing_git_config_asks(self):
        self.check(
            [
                ("git config core.hooksPath /tmp/hooks", ASK),
                ("git config --global core.hooksPath /tmp/hooks", ASK),
                ("git config --unset core.hooksPath", ASK),
                ("git config --unset-all core.hooksPath", ASK),
                ("git config --add core.hooksPath /tmp/hooks", ASK),
                ("git config --replace-all hook.x.command y", ASK),
                ("git config set core.hooksPath /tmp/hooks", ASK),
                ("git config unset core.hooksPath", ASK),
                ("git config -e core.hooksPath", ASK),
                # A value-taking option shifts the operands: not a plain lookup.
                ("git config --file cfg core.hooksPath", ASK),
                ("git config --type=path core.hooksPath", ASK),
            ]
        )

    def test_quiet_hooks_path_passes_on_subcommands_without_commit_or_push_hooks(self):
        quiet = "git -c core.hooksPath=/dev/null"
        self.check(
            [
                (f"{quiet} worktree add --detach /tmp/wt main", PASS),
                (f"{quiet} switch --detach main", PASS),
                (f"{quiet} checkout main", PASS),
                (f"{quiet} clone https://example.com/o/r.git /tmp/r", PASS),
                (f"{quiet} status", PASS),
                (f"{quiet} log --oneline -3", PASS),
                (f"{quiet} show HEAD", PASS),
                (f"{quiet} diff HEAD~1", PASS),
                (f"{quiet} rev-parse HEAD", PASS),
                (f"{quiet} ls-files", PASS),
                (f"git -C /tmp/wt {quiet.removeprefix('git ')} status", PASS),
            ]
        )

    def test_hooks_path_on_other_subcommands_keeps_asking(self):
        quiet = "git -c core.hooksPath=/dev/null"
        self.check(
            [
                (f"{quiet} commit -m x", ASK),
                (f"{quiet} push origin main", ASK),
                (f"{quiet} merge topic", ASK),
                (f"{quiet} rebase main", ASK),
                (f"{quiet} am p.patch", ASK),
                (f"{quiet} cherry-pick abc123", ASK),
                (f"{quiet} pull", ASK),
                (f"{quiet} worktree remove /tmp/wt", ASK),
                ("git -c core.hooksPath=/tmp/h $SUB", ASK),
                (f"{quiet} -c hook.x.command=y $SUB", ASK),
            ]
        )

    def test_subcommand_known_only_at_run_time_passes_with_the_quiet_path_only(self):
        quiet = "git -c core.hooksPath=/dev/null"
        self.check(
            [
                (f"{quiet} $SUB", PASS),
                (f'run() {{ {quiet} "$@"; }}; run status', PASS),
                (f"{quiet}", PASS),
                (f'{quiet} -c "user.name=$N" $SUB', PASS),
                ('g() { git -c "user.email=$E" "$@"; }; g log', PASS),
                ('git -c "$X" commit -m x', ASK),
            ]
        )

    def test_other_hooks_settings_keep_asking(self):
        self.check(
            [
                # A real hooks directory would run its post-checkout.
                ("git -c core.hooksPath=/tmp/evil checkout main", ASK),
                ("git -c core.hooksPath=/DEV/NULL checkout main", ASK),
                # A directory named like the subcommand does not end the options.
                ("git -c core.hooksPath=/dev/null -C status -c core.hooksPath=/tmp/h status", ASK),
                ("git -C status -c core.hooksPath=/dev/null status", PASS),
                ("git -c CORE.HOOKSPATH=/dev/null checkout main", PASS),
                ("git -c core.hooksPath=.githooks status", ASK),
                ("git -c hook.post-checkout.command=x checkout main", ASK),
                ("git -c core.hooksPath=/dev/null -c hook.x.command=y status", ASK),
                ('git -c "$CFG" status', ASK),
                ("git --config-env=core.hooksPath=VAR status", ASK),
                ("git -c core.hooksPath=/dev/null commit --no-verify -m x", ASK),
            ]
        )


class VersionAndHelp(Fixture):
    def test_version_and_help_only_pass(self):
        self.check(
            [
                ("uvx --version", PASS),
                ("npx --help", PASS),
                ("uv --version", PASS),
                ("npx -h", PASS),
                ("uvx -V", PASS),
            ]
        )

    def test_version_flag_does_not_cover_a_launched_command(self):
        self.check(
            [
                ('uvx "$TOOL" --version', ASK),
                ("pnpm add left-pad", ASK),
                ("npm install -g left-pad", ASK),
                ("brew install jq", ASK),
                ("uv pip install requests", ASK),
            ]
        )

    def test_version_passes_even_without_the_claude_sandbox(self):
        self.assertEqual(self.decision("uvx --version", extra_env={"KURA_AGENT": "pi"}), PASS)


class GoRunPinned(Fixture):
    def test_exact_version_passes(self):
        self.check(
            [
                ("go run example.com/o/tool/cmd/tool@v2.30.0 -terse ./...", PASS),
                (f"go run example.com/o/tool/cmd/tool@{SHA} ./...", PASS),
                ("go run example.com/o/tool/cmd/tool@v2.30.0-rc.1 ./...", PASS),
                ("go run -tags integration example.com/o/tool/v2@v2.30.0 ./...", PASS),
                ("go run --tags integration example.com/o/tool@v2.30.0 ./...", PASS),
                ("go run -buildmode exe -covermode set -coverpkg ./... -pgo off example.com/o/tool@v2.30.0", PASS),
            ]
        )

    def test_moving_or_missing_version_asks(self):
        self.check(
            [
                ("go run example.com/o/tool/cmd/tool@latest ./...", ASK),
                ("go run example.com/o/tool/cmd/tool@main ./...", ASK),
                ("go run example.com/o/tool/cmd/tool@v2 ./...", ASK),
                ("go run example.com/o/tool/cmd/tool@v2.30 ./...", ASK),
                ("go run example.com/o/tool/cmd/tool@0123abc ./...", ASK),
                ("go run example.com/o/tool/cmd/tool@ ./...", ASK),
                ("go run -exec ./wrap example.com/o/tool/cmd/tool@v2.30.0", ASK),
                ("go run ./cmd/tool example.com/o/other@v1.0.0", ASK),
                ("go run --tags x@v1.0.0 example.com/o/tool@latest", ASK),
                ("go install example.com/o/tool/cmd/tool@v2.30.0", ASK),
            ]
        )

    def test_pinned_go_run_keeps_the_runner_conditions(self):
        command = "go run example.com/o/tool/cmd/tool@v2.30.0 ./..."
        self.assertEqual(self.decision(command, extra_env={"KURA_AGENT": "pi"}), ASK)
        payload = {
            "tool_name": "Bash",
            "cwd": str(self.root),
            "tool_input": {"command": command, "dangerouslyDisableSandbox": True},
        }
        self.assertEqual(self.decision(None, payload=payload), ASK)

    def test_what_a_pinned_module_launches_is_checked(self):
        self.assertEqual(self.decision("go run example.com/o/sudo@v1.0.0 id"), ASK)
        self.assertEqual(self.decision("go run example.com/o/terraform@v1.5.7 apply -auto-approve"), ASK)


class SandboxSwitchedOff(Fixture):
    COMMAND = "npx -y left-pad"
    OFF = '{"sandbox": {"enabled": false}}'
    ON = '{"sandbox": {"enabled": true}}'

    def setUp(self):
        super().setUp()
        # The project: a repository root, so the settings search stops here.
        self.project = self.root / "project"
        (self.project / ".git").mkdir(parents=True)
        (self.project / "sub" / "dir").mkdir(parents=True)
        self.managed = self.root / "managed"
        self.managed.mkdir()

    def settings(self, content):
        folder = self.root / "claude-config"
        folder.mkdir(exist_ok=True)
        (folder / "settings.json").write_text(content)
        return {"CLAUDE_CONFIG_DIR": str(folder)}

    def write(self, directory, name, content):
        target = Path(directory) / ".claude"
        target.mkdir(exist_ok=True)
        (target / name).write_text(content)

    def flagged(self, extra_env=None, flag=True, cwd=None, command=None):
        payload = {
            "tool_name": "Bash",
            "cwd": str(cwd or self.project),
            "tool_input": {"command": command or self.COMMAND, "dangerouslyDisableSandbox": flag},
        }
        env = {"AGENT_GUARD_MANAGED_DIR": str(self.managed), **(extra_env or {})}
        return self.decision(None, payload=payload, extra_env=env)

    def test_flag_is_ignored_when_the_sandbox_is_off(self):
        for content in (self.OFF, '{"sandbox": {}}', "{}", '{"sandbox": "on"}'):
            with self.subTest(content=content):
                self.assertEqual(self.flagged(self.settings(content)), PASS)

    def test_flag_counts_when_the_sandbox_is_on_or_unknown(self):
        self.assertEqual(self.flagged(self.settings(self.ON)), ASK)
        self.assertEqual(self.flagged(self.settings("{not json")), ASK)
        self.assertEqual(self.flagged(self.settings("[]")), ASK)
        self.assertEqual(self.flagged({"CLAUDE_CONFIG_DIR": str(self.root / "missing")}), ASK)
        # No CLAUDE_CONFIG_DIR and no ~/.claude/settings.json under the scratch HOME.
        self.assertEqual(self.flagged(), ASK)

    def test_home_settings_file_is_the_fallback(self):
        (self.home / ".claude").mkdir()
        (self.home / ".claude" / "settings.json").write_text(self.OFF)
        self.assertEqual(self.flagged(), PASS)

    def test_a_project_file_alone_turns_the_sandbox_on(self):
        env = self.settings(self.OFF)
        for name in ("settings.json", "settings.local.json"):
            with self.subTest(name=name):
                self.write(self.project, name, self.ON)
                self.assertEqual(self.flagged(env), ASK)
                self.assertEqual(self.flagged(env, cwd=self.project / "sub" / "dir"), ASK)
                (self.project / ".claude" / name).unlink()
        self.assertEqual(self.flagged(env), PASS)
        # Started in a directory below the root, whose own file turns it on.
        self.write(self.project / "sub", "settings.local.json", self.ON)
        self.assertEqual(self.flagged(env, cwd=self.project / "sub" / "dir"), ASK)

    def test_project_dir_variable_and_unreadable_files(self):
        env = self.settings(self.OFF)
        other = self.root / "other"
        (other / ".git").mkdir(parents=True)
        self.write(other, "settings.local.json", self.ON)
        self.assertEqual(self.flagged({**env, "CLAUDE_PROJECT_DIR": str(other)}), ASK)
        self.write(self.project, "settings.json", "{not json")
        self.assertEqual(self.flagged(env), ASK)

    def test_managed_files_turn_the_sandbox_on(self):
        env = self.settings(self.OFF)
        # A file where the drop-in directory belongs cannot be read as one.
        (self.managed / "managed-settings.d").write_text("")
        self.assertEqual(self.flagged(env), ASK)
        (self.managed / "managed-settings.d").unlink()
        self.assertEqual(self.flagged(env), PASS)
        (self.managed / "managed-settings.json").write_text(self.ON)
        self.assertEqual(self.flagged(env), ASK)
        (self.managed / "managed-settings.json").write_text("{}")
        (self.managed / "managed-settings.d").mkdir()
        (self.managed / "managed-settings.d" / "10-box.json").write_text(self.ON)
        self.assertEqual(self.flagged(env), ASK)
        # A drop-in directory that cannot be listed may hold one that turns it on.
        (self.managed / "managed-settings.d" / "10-box.json").write_text("{}")
        self.assertEqual(self.flagged(env), PASS)
        (self.managed / "managed-settings.d").chmod(0)
        self.addCleanup((self.managed / "managed-settings.d").chmod, 0o700)
        self.assertEqual(self.flagged(env), ASK)

    def test_worktree_reads_the_main_checkout(self):
        env = self.settings(self.OFF)
        main = self.root / "main"
        (main / ".git" / "worktrees" / "wt").mkdir(parents=True)
        self.write(main, "settings.local.json", self.ON)
        tree = self.root / "tree"
        tree.mkdir()
        (tree / ".git").write_text(f"gitdir: {main}/.git/worktrees/wt\n")
        self.assertEqual(self.flagged(env, cwd=tree), ASK)
        # A relative pointer resolves against the directory of the .git file.
        (tree / ".git").write_text("gitdir: ../main/.git/worktrees/wt\n")
        self.assertEqual(self.flagged(env, cwd=tree), ASK)
        (tree / ".git").write_text("not a pointer")
        self.assertEqual(self.flagged(env, cwd=tree), ASK)
        # git init --separate-git-dir: nothing tells where the main checkout is.
        (tree / ".git").write_text("gitdir: ../store/worktrees/wt\n")
        self.assertEqual(self.flagged(env, cwd=tree), ASK)

    def test_a_settings_link_without_a_target_keeps_the_sandbox_on(self):
        env = self.settings(self.OFF)
        (self.project / ".claude").mkdir()
        (self.project / ".claude" / "settings.json").symlink_to(self.root / "gone.json")
        self.assertEqual(self.flagged(env), ASK)

    def test_search_stops_at_the_repository_root(self):
        # Hermetic: an enabling file above the repository root is never read, so the tests
        # cannot see the real home's settings. Without any .git only the start directory counts.
        env = self.settings(self.OFF)
        self.write(self.root, "settings.json", self.ON)
        self.assertEqual(self.flagged(env, cwd=self.project / "sub" / "dir"), PASS)
        bare = self.root / "bare" / "deep"
        bare.mkdir(parents=True)
        self.write(self.root / "bare", "settings.json", self.ON)
        self.assertEqual(self.flagged(env, cwd=bare), PASS)
        self.write(bare, "settings.json", self.ON)
        self.assertEqual(self.flagged(env, cwd=bare), ASK)

    def test_a_symlinked_start_directory_is_read_by_its_real_path(self):
        env = self.settings(self.OFF)
        self.write(self.project, "settings.local.json", self.ON)
        link = self.root / "deeplink"
        link.symlink_to(self.project / "sub" / "dir")
        self.assertEqual(self.flagged(env, cwd=link), ASK)

    def test_off_sandbox_does_not_lift_other_conditions(self):
        env = {**self.settings(self.OFF), "KURA_AGENT": "pi"}
        self.assertEqual(self.flagged(env), ASK)
        env = self.settings(self.OFF)
        for command in ("pnpm add left-pad", "brew install jq", 'npx -c "$X"'):
            with self.subTest(command=command):
                self.assertEqual(self.flagged(env, command=command), ASK)
        self.assertEqual(self.flagged(env, command="npx -y left-pad"), PASS)

    def test_unflagged_call_is_unchanged(self):
        self.assertEqual(self.decision(self.COMMAND), PASS)


class SmallRules(Fixture):
    def test_git_config_hook_key_with_a_run_time_word_asks(self):
        self.check(
            [
                ('git config core.hooksPath "$V"', ASK),
                ('git config "$FLAG" core.hooksPath', ASK),
                ('git config --get core.hooksPath "$V"', PASS),
                ("git config set core.hooksPath get", ASK),
            ]
        )

    def test_go_run_exec_flags_with_two_dashes_ask(self):
        base = "example.com/o/tool/cmd/tool@v2.30.0"
        self.check(
            [
                (f"go run --exec=./wrap {base}", ASK),
                (f"go run --toolexec ./wrap {base}", ASK),
                (f"go run -toolexec=./wrap {base}", ASK),
                (f"go run -exec ./wrap {base}", ASK),
                ("go run example.com/o/tool/v2@v2.0.0 x", PASS),
            ]
        )

    def test_capital_v_is_a_version_flag_for_uvx_and_aubx_only(self):
        self.check(
            [("uvx -V", PASS), ("aubx -V", PASS), ("npx -V", ASK), ("bunx -V", ASK), ("npx --version", PASS)]
        )

    def test_run_time_subcommand_after_a_run_time_option_value_asks(self):
        self.check(
            [
                ('git -C "$D" -c core.hooksPath=/tmp/h $SUB', ASK),
                ('git -c core.hooksPath=/tmp/h -C "$D" $SUB', ASK),
                ('git -C "$D" -c core.hooksPath=/dev/null $SUB', PASS),
                ('git -C "$D" status', PASS),
            ]
        )

    def test_command_ls_keeps_the_read_only_positions_but_bare_command_voids_them(self):
        self.check([(f"command ls; cat {PERMIT}*", PASS), (f"command; cat {PERMIT}*", ASK)])

    def test_multi_line_double_quoted_script_is_checked_line_by_line(self):
        self.check(
            [
                ('bash -c "echo a\nterraform apply"', ASK),
                ('bash -c "echo a\nsudo id"', ASK),
                ('bash -c "echo a\necho b"', PASS),
                ('bash -c "echo a\n  echo \\"b\\" > /dev/null"', PASS),
            ]
        )


class PermitNameWithCommand(Fixture):
    def test_command_read_tool_counts_as_that_tool(self):
        self.check(
            [
                (f"command grep -r {PERMIT} docs/", PASS),
                (f"command rg -n {PERMIT} .", PASS),
                (f"command cat ~/.local/state/agent-hooks/{PERMIT}s/k.json", PASS),
                (f"command ls {PERMIT}*", PASS),
                (f"command -v {PERMIT}", PASS),
                (f"command -V {PERMIT}", PASS),
                (f"command -pv {PERMIT}", PASS),
            ]
        )

    def test_command_elsewhere_does_not_taint_a_read(self):
        self.check(
            [
                (f"command grep -r todo docs/; ls {PERMIT}*", PASS),
                (f"command -v rg; rg -n {PERMIT} .", PASS),
                (f"command grep -r {PERMIT} . | command head -n 3", PASS),
                (f"set -o pipefail; command grep -rn {PERMIT} . | head -n 5", PASS),
            ]
        )

    def test_everything_else_keeps_asking(self):
        self.check(
            [
                (f"command python3 {PERMIT}", ASK),
                (f"command cp {PERMIT} /tmp/x", ASK),
                (f"command -p grep {PERMIT} .", ASK),
                (f"command eval 'x'; ls {PERMIT}*", ASK),
                (f"command exec ls {PERMIT}*", ASK),
                (f"command source {PERMIT}", ASK),
                (f"command grep -r x . ; python3 {PERMIT}", ASK),
                (f"command grep -r {PERMIT} . > copy.txt", ASK),
                (f"command grep -r {PERMIT} . | python3 -", ASK),
                (f"command -v {PERMIT} > copy.txt", ASK),
                (f"command find . -name x -exec python3 {PERMIT} ;", ASK),
                (f"PATH=. command grep -r {PERMIT} .", ASK),
                (f"grep() {{ python3 \"$@\"; }}; command grep -r {PERMIT} .", ASK),
                (f"command ./grep {PERMIT}", ASK),
                (f"{PERMIT} --issue", ASK),
                (f"python3 {PERMIT}.py", ASK),
            ]
        )


class ReviewGaps(Fixture):
    def test_unparseable_nested_script_asks(self):
        self.check(
            [
                ('bash -c "echo 5$; sudo id"', ASK),
                ("bash -c 'echo 5$; sudo id'", ASK),
                ('bash -c "echo 5$; terraform apply"', ASK),
                ('bash -c ""', PASS),
                ('bash -c "  "', PASS),
            ]
        )

    def test_a_heredoc_is_code_only_when_the_shell_reads_its_script_from_it(self):
        data = '<<\'E\'\n{"a": 1}\nit doesn\'t parse; sudo id\nE'
        code = "<<'E'\nls\nsudo id\nE"
        self.check(
            [
                (f"bash ./run.sh {data}", PASS),
                (f"bash -x -o pipefail ./run.sh {data}", PASS),
                (f"env A=1 sh ./run.sh {data}", PASS),
                (f'bash "$D/run.sh" {data}', PASS),
                (f"nix shell nixpkgs#bash -c bash ./run.sh {data}", PASS),
                (f"nix shell nixpkgs#bash -c bash {code}", ASK),
                (f"bash {code}", ASK),
                (f"bash -s x {code}", ASK),
                (f"bash -eo pipefail {code}", ASK),
                (f"bash /dev/stdin {code}", ASK),
                (f"bash /dev/fd/3 3{code}", ASK),
                (f"bash $OPTS {code}", ASK),
                (f"zsh --emulate sh {code}", ASK),
            ]
        )

    def test_an_unquoted_heredoc_is_read_without_its_escapes(self):
        self.check(
            [
                ("bash <<EOF\nx=\\$(date)\necho \\$x\nEOF", PASS),
                ("bash <<EOF\nx=\\$(sudo id)\nEOF", ASK),
                ('bash <<EOF\necho "\\$(sudo id)"\nEOF', ASK),
                # With a quoted delimiter the backslash reaches the inner shell.
                ("bash <<'EOF'\necho \"\\$(sudo id)\"\nEOF", PASS),
            ]
        )

    def test_git_config_read_words_as_values_are_still_writes(self):
        self.check(
            [
                ("git config core.hooksPath get-regexp", ASK),
                ("git config core.hooksPath get", ASK),
                ("git config core.hooksPath list", ASK),
                ("git config core.hooksPath get-all", ASK),
                ("git config core.hooksPath --global", ASK),
                ("git config core.hooksPath --get", ASK),
                ("git config get core.hooksPath", PASS),
                ("git config --file cfg --get core.hooksPath", PASS),
                ("git config --file --get-regexp core.hooksPath /tmp/hooks", ASK),
                ('git config "$SCOPE" --get core.hooksPath', PASS),
            ]
        )

    def test_run_time_words_and_empty_runners_keep_asking(self):
        self.check(
            [
                ("go run $F example.com/o/tool@v1.0.0", ASK),
                ("go run example.com/o/sudo/v2@v2.0.0 id", ASK),
                ("npx", ASK),
                ("uvx", ASK),
                (f"command -v $(printf {PERMIT})", ASK),
            ]
        )



class GcloudSsh(Fixture):
    def test_judged_like_ssh(self):
        vm = "gcloud compute ssh me@shop-dev-vm --project shop-dev --zone z1 --tunnel-through-iap"
        prod = "gcloud compute ssh shop-prod-db --project=shop --zone z1 --quiet"
        for command, expected in [
            (f"{vm} --command 'sudo systemctl restart app'", PASS),
            (f"{vm} --command='ls' -- -o BatchMode=yes -o ConnectTimeout=30 2>&1", PASS),
            (f'{vm} --command="$(cat run.sh)"', PASS),
            (f"{vm} --command 'bash -s' < run.sh", PASS),
            (vm, PASS),
            (f"{vm} --internal-ip -q --command ls -- -o LogLevel=ERROR", PASS),
            (f"{vm} -- -o ServerAliveInterval=5 -o ConnectionAttempts=2", PASS),
            (f"{vm} --command 'ssh prod-1 reboot'", PASS),
            # Known by the name of the VM or by the project.
            (f"{prod} --command 'uptime; docker ps'", PASS),
            (f"{prod} --command 'sudo systemctl restart app'", ASK),
            (f"{prod} --command 'echo x > /etc/app.conf'", ASK),
            (f"{prod} --command 'bash -s' < run.sh", ASK),
            (f'{prod} --command="$C"', ASK),
            (prod, ASK),
            ("gcloud compute ssh web-prod01 --project shop --command 'rm -r /srv'", ASK),
            ("gcloud compute ssh shopprod-db --project shop --command 'rm -r /srv'", ASK),
            ("gcloud compute ssh db --project shop-prod --command 'rm -r /srv'", ASK),
            ("gcloud compute ssh db --project shop-prod --command uptime", PASS),
            (f"{prod} <<'E'\nuptime\nE", PASS),
            (f"{prod} --command 'ssh shop-prod-web rm -r /srv'", ASK),
            ("gcloud compute ssh jump --project shop-prod --command 'ssh db reboot'", ASK),
            # Not known where it goes, or what else it does.
            ("gcloud compute ssh shop-dev-vm --project 123456789012 --command uptime", ASK),
            ("gcloud compute ssh 3847562910473829104 --project shop-dev --command ls", ASK),
            ('gcloud compute ssh shop-dev-vm --project shop-dev --zone "${A[@]}"', ASK),
            ('gcloud compute ssh shop-dev-vm --project shop-dev --zone ${A[*]}', ASK),
            ('gcloud compute ssh shop-dev-vm --project shop-dev --zone "$Z"', PASS),
            ('mise x -- gcloud compute ssh shop-dev-vm --project shop-dev --zone "$@"', ASK),
            (f'{vm} --command="$@"', ASK),
            ("gcloud compute ssh vm --project shop-dev --zone {z1,--project=shop-prod}", ASK),
            ('gcloud --project="$P" compute ssh shop-prod-db --command reboot', ASK),
            ("gcloud $FLAGS compute ssh shop-prod-db --project shop --command reboot", ASK),
            ('gcloud --project="$P" compute instances list --filter ssh', PASS),
            ("gcloud compute ssh shop-dev-vm --command uptime", ASK),
            ('gcloud compute ssh shop-dev-vm --project "$P" --command uptime', ASK),
            ('gcloud compute ssh shop-dev-vm --project="$P" --command uptime', ASK),
            ("gcloud compute ssh shop-dev-vm --project=shop-{dev,pr{,o}d} --command ls", ASK),
            ("gcloud compute ssh projects/p/zones/z/instances/db --project shop-dev", ASK),
            ('gcloud compute ssh "$VM" --project shop-dev --command uptime', ASK),
            (f"{vm} --project shop-prod --command uptime", ASK),
            (f"{vm} --force-key-file-overwrite --command uptime", ASK),
            (f"{vm} --ssh-flag='-o ProxyCommand=./x' --command uptime", ASK),
            (f"{vm} --command uptime -- -o ProxyCommand=./x", ASK),
            (f'{vm} --command uptime -- -o "$X"', ASK),
            (f"{vm} --command uptime -- -o BatchMode=yes reboot", ASK),
            (f"{vm} --command uptime -- -i LogLevel=x", ASK),
            (f"{vm} -- rm -r /srv", ASK),
            ("gcloud compute scp a shop-dev-vm:/srv --project shop-dev", ASK),
        ]:
            with self.subTest(command=command):
                self.assertEqual(self.decision(command), expected)


class GcloudSshTargets(Fixture):
    def test_the_target_list_decides(self):
        vm = "gcloud compute ssh live-db --project shop --command"
        for hosts, values, command, expected in [
            ('["live-*"]', '["prod"]', f"{vm} uptime", PASS),
            ('["live-*"]', '["prod"]', f"{vm} 'rm -r /srv'", ASK),
            ('["prod-*"]', '["prod"]', f"{vm} 'rm -r /srv'", PASS),
            ('["prod-*"]', '["l?ve"]', f"{vm} 'rm -r /srv'", ASK),
            ('["prod-*"]', '["s?op"]', f"{vm} 'rm -r /srv'", ASK),
            ('["prod-*"]', '["SHOP"]', f"{vm} 'rm -r /srv'", ASK),
            ('["prod-*"]', "[]", f"{vm} uptime", ASK),
            ('["prod-*"]', '[""]', f"{vm} uptime", ASK),
        ]:
            with self.subTest(hosts=hosts, values=values, command=command):
                target = self.root / "config" / "agent-guard" / "prod-targets.toml"
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(f"ssh_hosts = {hosts}\nvalues = {values}\n")
                env = {"XDG_CONFIG_HOME": str(self.root / "config")}
                self.assertEqual(self.decision(command, extra_env=env), expected)


class ReadsOnly(Fixture):
    """Calls that change nothing, each beside a neighbour that does."""

    def test_execute_sql_with_one_query_that_only_reads(self):
        run = "gcloud sql instances execute-sql i --project=p --database=d --sql="
        self.check(
            [
                (run + "\"SELECT count(*) FROM t WHERE a LIKE '%;%' ORDER BY 1;\"", PASS),
                (run + '"WITH a AS (SELECT 1) SELECT * FROM a"', PASS),
                ('gcloud beta sql instances execute-sql "$I" --project=$1 --sql="SELECT 1"', PASS),
                ('run() { "$@"; }; run gcloud sql instances execute-sql "$I" --project="$P" --sql="SELECT 1"', PASS),
                ('run() { "$@"; }; run gcloud sql instances execute-sql i --sql="$Q"', ASK),
                (run + '"$Q"', ASK),
                (run + "@f.sql", ASK),
                (run + '"SELECT 1" --flags-file=f', ASK),
                ('gcloud sql instances execute-sql --flags-file="$F" i --sql="SELECT 1"', ASK),
                (run + '"SELECT 1" --sql="DELETE FROM t"', ASK),
                ("gcloud sql instances delete i", ASK),
            ]
        )

    def test_a_select_that_may_change_data_asks(self):
        run = "gcloud sql instances execute-sql i --sql="
        for sql in (
            "SELECT nextval('s')",
            "SELECT nextval/* x */('s')",
            "SELECT NEXT VALUE FOR s",
            "SELECT public.f(1)",
            "SELECT public . count(1)",
            'SELECT "f"(1)',
            "SELECT * INTO t2 FROM t",
            "SELECT id FROM t FOR UPDATE",
            "SELECT id FROM t LOCK IN SHARE MODE",
            "WITH d AS (DELETE FROM t RETURNING 1) SELECT * FROM d",
            "SELECT 1; DELETE FROM t",
            "SELECT 1; VACUUM t",
            "VACUUM t",
            "SELECT 1 DROP TABLE t",
            "SELECT 1 --1 ; DELETE FROM t",
            "SELECT 1 -- x\r; DELETE FROM t",
            "SELECT 1 /*! ; DELETE FROM t */",
            "SELECT 1 /* a /* b */ '*/; DELETE FROM t; --'",
            "SELECT E'a\\\\'b'; DELETE FROM t; --'",
            "SELECT $$'$$; DELETE FROM t; --'",
        ):
            with self.subTest(sql=sql):
                self.assertEqual(self.decision(run + shlex.quote(sql)), ASK)

    def test_sql_handed_to_a_helper_is_judged_per_call(self):
        helper = 'G=gcloud; q() { "$G" sql instances execute-sql i --sql="$1"; }; '
        two = 'q() { gcloud sql instances execute-sql i --database="$1" --sql="$2"; }; '
        self.check(
            [
                (helper + 'q "SELECT 1"; q "SELECT 2"', PASS),
                (helper + 'q "SELECT 1"; q "DROP TABLE t"', ASK),
                ('q() { gcloud sql instances execute-sql i --sql="$1"; }; q "$X"', ASK),
                (helper + 'for i in 1; do q "SELECT 1"; done; for i in 1; do q "DROP TABLE t"; done', ASK),
                ('q() { for i in 1; do gcloud sql instances execute-sql i --sql="$1"; done; }; '
                 'q "SELECT 1"; q "DROP TABLE t"', ASK),
                ('q() { [ "$1" = -v ] && shift; gcloud sql instances execute-sql i --sql="$1"; }; '
                 'q "DROP TABLE t" "SELECT 1"', ASK),
                (helper + 'q "SELECT 1"; [ -n "$DRY" ] && q() { echo "$1"; }; q "DROP TABLE t"', ASK),
                # What stands in front of the SQL may be no word or several.
                (two + "q $D 'select 1'; q \"$D\" 'select 1' 'drop table t'", PASS),
                (two + "q $D 'select 1' 'drop table t'", ASK),
                (two + "q \"${D[@]}\" 'select 1' 'drop table t'", ASK),
                (two + "q {a,'drop table t'} 'select 1'", ASK),
                (two + "q * 'select 1'", ASK),
                # Not followed for SQL: a function that changes its arguments or calls itself.
                ('q() { while [ $# -gt 0 ]; do gcloud sql instances execute-sql i --sql="$1"; shift; done; }; '
                 'q "SELECT 1" "DROP TABLE t"', ASK),
                ('q() { set -e "DROP TABLE t"; gcloud sql instances execute-sql i --sql="$1"; }; q "SELECT 1"', ASK),
                ('q() { gcloud sql instances execute-sql i --sql="$1"; [ "$2" ] || q "DROP TABLE t" x; }; q "SELECT 1"', ASK),
                ('set -- "SELECT 1"; set "DROP TABLE t"; gcloud sql instances execute-sql i --sql="$1"', ASK),
                # A shell of its own has its own arguments.
                ("q() { bash -c 'gcloud sql instances execute-sql i --sql=\"$1\"' _ \"$2\"; }; "
                 'q "SELECT 1" "DROP TABLE t"', ASK),
                # Nothing here shows what a shell that gets the function calls it with.
                (helper, ASK),
                (helper + "q 'SELECT 1'; export -f q; bash -c 'q \"DROP TABLE t\"'", ASK),
                (helper + "q 'SELECT 1'; bash -c \"$(declare -f q); q 'DROP TABLE t'\"", ASK),
                ("set -a; " + helper + "q 'SELECT 1'; bash -c 'q \"DROP TABLE t\"'", ASK),
                (helper + 'q "SELECT 1"; coproc q "DROP TABLE t"', ASK),
                (helper + """q "SELECT 1"; alias z='q "DROP TABLE t"'; z""", ASK),
                ("a() { " + helper + 'q "SELECT 1"; }; a prod', PASS),
            ]
        )

    def test_listing_or_printing_a_credential_path(self):
        self.check(
            [
                ("ls -la ~/.aws 2>&1 | head -n 3", PASS),
                ("stat ~/.aws/credentials; [ -f ~/.aws/credentials ]", PASS),
                ("printf '%s\\n' ~/.aws/credentials", PASS),
                ('printf -v P %s ~/.aws/credentials; cat "$P"', ASK),
                ('printf "$OPT" P %s ~/.aws/credentials; cat "$P"', ASK),
                ("/bin/ls ~/.aws/credentials > /dev/null 2>&1 && echo there", PASS),
                ("/tmp/x/ls ~/.aws/credentials", ASK),
                ("PATH=/tmp/x ls ~/.aws/credentials", ASK),
                ("ls ~/.ssh/id_* > keys; xargs cat < keys", ASK),
                ("> keys ls ~/.ssh/id_rsa; xargs cat < keys", ASK),
                ("{ ls ~/.ssh/id_*; } | sort > keys; xargs cat < keys", ASK),
                ("ls ~/.ssh/id_* > >(xargs cat)", ASK),
                ("ls ~/.ssh/id_* | sort -u | cut -f1", PASS),
                ("printf '%s\\0' ~/.ssh/id_rsa | sort --files0-from=-", ASK),
                ("echo ~/.ssh/id_rsa | file -f -", ASK),
                ("echo ~/.ssh/id_rsa | file -bf-", ASK),
                ("sort() { xargs cat; }; ls ~/.ssh/id_* | sort", ASK),
                ("echo ~/.ssh/id_rsa <<E | xargs cat\nE", ASK),
                ("exec > keys; ls ~/.ssh/id_*", ASK),
                ("test -f ~/.aws/credentials && echo '~/.aws/credentials exists'", PASS),
                ("ls ~/.ssh/id_* | xargs cat", ASK),
                ("(ls ~/.ssh/id_*) | xargs cat", ASK),
                ("cat $(ls ~/.ssh/id_* | head -1)", ASK),
                ("ls ~/.ssh/id_* | while read f; do cat $f; done", ASK),
                ("f() { ls ~/.ssh/id_*; }; f; f | xargs cat", ASK),
                ("f() { for i in 1; do ls ~/.ssh/id_*; done; }; f; f | xargs cat", ASK),
                ("head -n 1 ~/.aws/credentials", ASK),
            ]
        )

    def test_cf_calls_that_only_show_something(self):
        delete = "cf dns records delete a -z z"
        replace = "cf rulesets entrypoint replace p -z z --body x"
        self.check(
            [
                ("cf schema dns records create", PASS),
                ("cf -z schema dns records delete a", ASK),
                (f"{delete} --dry-run", PASS),
                (f'{delete} --dry-run --x="$(cat f)"', PASS),
                (f"{delete} --dry-run false", ASK),
                (f"{delete} --dry-run=false", ASK),
                (f"{delete} --dry-run --dry-run=false", ASK),
                (f"{delete} -- --dry-run", ASK),
                (f"{delete} --dry-run true --dry-run=false", ASK),
                (f'{delete} --dry-run --dry-run="$D"', ASK),
                (f'{delete} --dry-run "--no-dry-run=$D"', ASK),
                (f"{delete} --dry-run ''; sudo id", ASK),
                (f'{delete} --dry-run --x="$V"', PASS),
                (f"{delete} --dry-run --x=$V", ASK),
                (f"{delete} --dry-run $X", ASK),
                (f"{delete} --dry-run --no-dry-run", ASK),
                ("cf pages projects delete a --dry-run", ASK),
                (f"{replace} --validate-only", PASS),
                (f"{replace} --validate-only false", ASK),
                ("cf rulesets create --validate-only", ASK),
            ]
        )

    def test_aws_calls_that_send_nothing_or_count(self):
        self.check(
            [
                ('aws iam "$OP" --generate-cli-skeleton', PASS),
                ("aws bedrock-runtime count-tokens --model-id m", PASS),
                ("aws iam delete-role --role-name r", ASK),
            ]
        )

    def test_a_cloud_host_in_a_body_is_no_request_to_it(self):
        body = "-d '<a xmlns=\"http://s3.amazonaws.com/doc/\"/>'"
        self.check(
            [
                (f"curl -X PUT {body} http://127.0.0.1:9000/b", PASS),
                ("curl http://127.0.0.1/ --data=https://storage.googleapis.com/b", PASS),
                ("curl -X PUT -H 'Origin: https://x.googleapis.com' http://127.0.0.1/", PASS),
                (f'curl -X PUT {body} "$URL"', ASK),
                ('curl "$URL" --data=https://storage.googleapis.com/b', ASK),
                (f"curl -X PUT {body} https://b.s3.amazonaws.com/k", ASK),
                ("curl --data --user-agent https://storage.googleapis.com/b", ASK),
                ("curl -X DELETE -- --data https://storage.googleapis.com/b", ASK),
            ]
        )

    def test_a_detached_checkout_discards_nothing(self):
        self.check(
            [
                ('git -C "$X" checkout --detach origin/dev', PASS),
                ('git -C "$X" checkout -d origin/dev', PASS),
                ('git -C "$X" checkout -f --detach origin/dev', ASK),
            ]
        )

    def test_a_git_setting_whose_key_is_spelled_out(self):
        self.check(
            [
                ('git -c "user.email=$E" commit -m x', PASS),
                ('git -c user.email="$E" commit -m x', PASS),
                ("git -c user.email=$E commit -m x", ASK),
                ('git -c "user.email=${E[@]}" commit -m x', ASK),
                ('git -c "core.hooksPath=$H" commit -m x', ASK),
                ('git -c "include.path=$F" commit -m x', ASK),
                ('GIT="git -c user.name=$N -c user.email=$E"; $GIT commit -m x', PASS),
                ('g=(git -c "user.email=$E"); "${g[@]}" commit -m x', PASS),
                ('run() { "$@"; }; run git -c "user.email=$E" commit -m x', PASS),
                ('run() { "$@"; }; run git -c "core.hooksPath=$H" commit -m x', ASK),
            ]
        )


if __name__ == "__main__":
    unittest.main()
