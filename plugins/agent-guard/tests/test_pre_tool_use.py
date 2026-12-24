"""Decisions of hooks/pre_tool_use.py, run the way hooks/hooks.json starts it.

Ported from the home-manager agent-guard suite (tests/lib/agent_guard.py).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import agent_guard_fixture as fx  # noqa: E402
from agent_guard_fixture import Fixture, hook_argv, setUpModule, tearDownModule  # noqa: E402,F401

class HelpAndVersion(Fixture):
    def test_bare_version_or_help_on_a_prod_host_passes(self):
        self.check(
            [
                # Known-good: a bare program asked only for its version or help.
                ("ssh -o BatchMode=yes prod-otel otelcol-contrib --version", None),
                ("ssh prod-nats 'nats-server --version'", None),
                ("ssh prod-x 'haproxy --help'", None),
                # Boundary: another word, a path-named program or a run-time word asks.
                ("ssh prod-x 'otelcol-contrib --version --config /etc/x.yaml'", "ask"),
                ("ssh prod-x 'otelcol-contrib validate --help'", "ask"),
                ("ssh prod-x '/opt/release/deploy --version'", "ask"),
                ("ssh prod-x 'otelcol-contrib $FLAG'", "ask"),
                # -V is verbose or verify for many tools; shells run stdin with it.
                ("ssh prod-nats 'nats-server -V'", "ask"),
                ("ssh prod-x 'echo \"systemctl restart nginx\" | sh -V'", "ask"),
                ("ssh prod-x 'sh -V < /opt/deploy.sh'", "ask"),
                ("ssh prod-x 'dash --version'", "ask"),
                ("ssh prod-x 'fsck -V'", "ask"),
                # A bare name that may ignore its flags: rollout words, power and services.
                ("ssh prod-x 'deploy --help'", "ask"),
                ("ssh prod-x 'sudo deploy --help'", "ask"),
                ("ssh prod-x 'reboot --help'", "ask"),
                ("ssh prod-x 'shutdown --help'", "ask"),
                ("ssh prod-x 'backup --help'", "ask"),
                ("ssh prod-x 'restart-app --help'", "ask"),
                ("ssh prod-x 'purge-cache --version'", "ask"),
                # Known-bad: unchanged writes.
                ("ssh prod-x 'otelcol-contrib --config /etc/x.yaml'", "ask"),
            ]
        )

    def test_help_on_a_secret_reading_form_passes(self):
        self.check(
            [
                ("sops decrypt --help", None),
                ("sops --version", None),
                ("age --help", None),
                ("gh auth token --help", None),
                # Boundary: --version or -V does not stop sops from reading the file.
                ("sops decrypt secrets --version", "ask"),
                ("sops decrypt secrets -V", "ask"),
                ("sops decrypt -V", "ask"),
                # Boundary: a file operand, another flag or a run-time word asks.
                ("sops decrypt secrets.enc.yaml --help", "ask"),
                ("sops decrypt n8n/secrets --help", "ask"),
                ("sops -d --help", "ask"),
                ('sops decrypt "$F" --help', "ask"),
                ("gh auth token -h", "ask"),
                ("security find-generic-password login --help", "ask"),
                # Known-bad: unchanged decrypts.
                ("sops decrypt secrets.enc.yaml", "ask"),
                ("sops -d secrets.enc.yaml", "ask"),
                ("age -d -i k.txt s.age", "ask"),
            ]
        )


class Prod(Fixture):
    def test_ssh_reads_pass_and_writes_ask(self):
        self.check(
            [
                ("ssh prod-deploy 'systemctl status nginx'", None),
                (
                    "ssh -o BatchMode=yes prod-platform 'hostname; ip -4 -o addr show'",
                    None,
                ),
                ("ssh prod-x 'cat /etc/os-release 2>/dev/null | head -n 3'", None),
                ("ssh prod-x '. /etc/os-release; echo $PRETTY_NAME'", None),
                ("ssh prod-x 'docker ps; docker logs api --tail 20'", None),
                ("ssh prod-deploy 'docker restart api'", "ask"),
                (
                    "ssh prod-deploy 'gcloud compute security-policies rules create 1'",
                    "ask",
                ),
                ("ssh prod-x 'echo hi > /etc/motd'", "ask"),
                ("ssh prod-x 'printenv'", "ask"),
                ("ssh prod-x 'sed -i s/a/b/ /etc/x'", "ask"),
                ("ssh prod-deploy", "ask"),
                ("ssh deploy@prod-db1 'systemctl restart postgresql'", "ask"),
                ("ssh host-a 'docker restart api'", None),
                ("ssh -J prod-jump host-b 'docker restart api'", None),
                ("ssh -G prod-ldap", None),
                ("ssh prod-x 'sudo -iu app podman ps'", None),
                (
                    "ssh prod-deploy 'ssh stg-service \"sudo systemctl restart x\"'",
                    None,
                ),
                ("ssh prod-deploy 'ssh prod-db1 \"systemctl restart x\"'", "ask"),
                ("ssh prod-deploy 'ssh prod-db1 \"systemctl status x\"'", None),
                (
                    "ssh prod-deploy 'for h in stg-a stg-b; do ssh $h \"kill 1\"; done'",
                    None,
                ),
                (
                    "ssh prod-deploy 'for h in prod-a prod-b; do ssh $h \"kill 1\"; done'",
                    "ask",
                ),
                ("ssh prod-x 'curl -s -o /dev/null -w %{http_code} http://x/'", "ask"),
                ("ssh prod-x 'curl -s -o page.html http://x/'", "ask"),
                (
                    "ssh prod-x 'git -C repo tag --contains abc; git symbolic-ref HEAD'",
                    None,
                ),
                ("ssh prod-x 'git -C repo pull --ff-only'", "ask"),
                ("ssh prod-x 'mise which bun'", None),
                (
                    "ssh prod-x 'sudo -n -u postgres patronictl -c /etc/p.yml list'",
                    None,
                ),
                ("ssh prod-x 'exec patronictl -c /etc/p.yml switchover'", "ask"),
            ]
        )

    def test_ssh_stdin_scripts(self):
        self.check(
            [
                ("ssh prod-x bash -s <<'EOF'\nsystemctl status x\nuptime\nEOF", None),
                ("ssh prod-x bash -s <<'EOF'\nsystemctl restart x\nEOF", "ask"),
                ("ssh prod-x bash -s < deploy.sh", "ask"),
                ("ssh prod-x 'bash -c \"kill 1\"'", "ask"),
            ]
        )

    def test_loop_hosts_resolve_from_static_words(self):
        self.check(
            [
                ("for h in prod-a prod-b; do ssh \"$h\" 'kill 1'; done", "ask"),
                ('for h in prod-a prod-b; do ssh "$h" uptime; done', None),
                ("for h in host-a host-b; do ssh \"$h\" 'kill 1'; done", None),
            ]
        )

    def test_copies_and_arguments(self):
        self.check(
            [
                ("scp app.tar prod-deploy:/opt/", "ask"),
                ("scp prod-deploy:/var/log/x.log .", None),
                ("rsync -av dist/ deploy@prod-web:/srv/", "ask"),
                ("DEPLOY_ENV=prod ./deploy.sh", "ask"),
                ("./deploy.sh --env prod", "ask"),
                ("./deploy.sh --env=production", "ask"),
                ("./deploy.sh --env stg", None),
                ("mise run deploy:prod", "ask"),
                ("make deploy-prod", "ask"),
                ("npm run build:prod", None),
            ]
        )

    def test_mcp(self):
        cases = [
            ("mcp__example-mcp-prod__draft_project_config", "ask"),
            ("mcp__example-mcp-prod__list_projects", None),
            ("mcp__example-mcp-prod__get_status", None),
            ("mcp__gws-gmail__send_message", None),
            ("Read", None),
        ]
        for tool, expected in cases:
            with self.subTest(tool=tool):
                self.assertEqual(self.decision("", tool=tool), expected)


class Cloud(Fixture):
    def test_mutations_ask_and_reads_pass(self):
        self.check(
            [
                ("gcloud compute firewall-rules describe x", None),
                ("gcloud compute instances describe create-vm", None),
                ("gcloud compute firewall-rules create x --allow tcp:22", "ask"),
                ("gcloud run deploy api --image x", "ask"),
                ("gcloud compute ssh prod-x", "ask"),
                ("terraform plan", None),
                ("terraform -chdir=infra apply -auto-approve", "ask"),
                ("tofu destroy", "ask"),
                ("terraform state rm aws_instance.x", "ask"),
                ("cf email-routing rules create --zone x", "ask"),
                ("cf zones list", None),
                ("gws tasks tasks insert --help", None),
                (
                    "aws --profile prod ec2 terminate-instances --instance-ids i-1",
                    "ask",
                ),
                ("aws s3 ls", None),
                ("aws s3 cp a s3://b/", "ask"),
                ("curl -X POST https://api.cloudflare.com/client/v4/zones", "ask"),
                ("curl -d '{}' https://compute.googleapis.com/x", "ask"),
                ("curl https://api.cloudflare.com/client/v4/zones", None),
                ("curl -X POST https://example.com/hook", None),
            ]
        )


class Installers(Fixture):
    def unsandboxed(self, command, extra_env=None):
        payload = {
            "tool_name": "Bash",
            "cwd": str(self.root),
            "tool_input": {"command": command, "dangerouslyDisableSandbox": True},
        }
        return self.decision(None, payload=payload, extra_env=extra_env)

    RUNNERS = (
        "npx -y skills add x",
        "cd web && npx vitest",
        "env FOO=1 npx foo",
        "bash -c 'npx foo'",
        "bash <<'EOF'\nnpx foo\nEOF",
        "npm exec foo",
        "npm x foo",
        "pnpm dlx create-vite",
        "yarn dlx x",
        "bunx vitest",
        "aubx foo",
        "aube x foo",
        "uvx ruff",
        "uv tool run ruff check .",
        "npx --yes --package renovate -- renovate-config-validator --strict renovate.json",
        "npx -y react-doctor@0.9.23 --help",
        "bunx oxfmt@0.73.0 --check README.md",
        "mise exec npm:skills@latest -- skills --version",
        "mise x pipx:black -- black .",
        "mise x aqua:rhysd/actionlint@latest -- actionlint .github/workflows/x.yml",
        "nix shell nixpkgs#duckdb -c duckdb",
        "nix shell --inputs-from . nixpkgs#lua5_4 -c sh -c 'command -v lua'",
        "nix run nixpkgs#hello",
        "timeout 120 nix shell nixpkgs#ffmpeg -c ffmpeg -version",
    )

    def test_one_shot_runners_pass_inside_the_sandbox(self):
        self.check([(command, None) for command in self.RUNNERS])

    def test_one_shot_runners_ask_outside_the_sandbox(self):
        for command in self.RUNNERS:
            with self.subTest(command=command):
                self.assertEqual(self.unsandboxed(command), "ask")

    def test_sandbox_flag_false_counts_as_sandboxed(self):
        payload = {
            "tool_name": "Bash",
            "cwd": str(self.root),
            "tool_input": {"command": "npx foo", "dangerouslyDisableSandbox": False},
        }
        self.assertIsNone(self.decision(None, payload=payload))

    def test_any_other_sandbox_flag_value_asks(self):
        for value in ("true", 1, "yes", 0, 0.0):
            payload = {
                "tool_name": "Bash",
                "cwd": str(self.root),
                "tool_input": {"command": "npx foo", "dangerouslyDisableSandbox": value},
            }
            with self.subTest(value=value):
                self.assertEqual(self.decision(None, payload=payload), "ask")

    def test_launched_command_is_still_checked(self):
        self.check(
            [
                ("npx prettier --check .", None),
                ("nix shell nixpkgs#terraform -c terraform apply", "ask"),
                ("nix shell nixpkgs#google-cloud-sdk -c gcloud projects delete x", "ask"),
                ("uvx --from awscli aws s3 rm s3://b/k", "ask"),
                ("mise x aqua:hashicorp/terraform -- terraform destroy", "ask"),
                ("nix run nixpkgs#terraform -- apply", "ask"),
                ("npx --yes --package @google-cloud/cli -- gcloud projects delete x", "ask"),
                ("bunx terraform@1 destroy", "ask"),
            ]
        )

    def test_unknown_launch_asks(self):
        self.check(
            [
                ("npx -c 'eslint .'", "ask"),
                ("npx --call='eslint .'", "ask"),
                ('npx "$PKG"', "ask"),
                ("npx -y", "ask"),
                ('nix shell nixpkgs#jq -c "$CMD"', "ask"),
                ("nix run", "ask"),
            ]
        )

    def test_interactive_nix_shell_passes(self):
        self.check([("nix shell nixpkgs#jq", None)])

    def test_nix_run_arguments_belong_to_the_program(self):
        self.check(
            [
                # Every word after the installable is the program's, with or without --.
                ("nix run nixpkgs#terraform apply", "ask"),
                ("nix run nixpkgs#openssh prod-db reboot", "ask"),
                # nix options after the installable are still nix's until --.
                ("nix run nixpkgs#hello --greeting hi", None),
                ("nix run nixpkgs#terraform --inputs-from . -- apply", "ask"),
                (
                    "nix run nixpkgs#terraform --extra-experimental-features "
                    "'nix-command flakes' -- apply",
                    "ask",
                ),
                (
                    "nix run nixpkgs#terraform --override-input nixpkgs "
                    "github:NixOS/nixpkgs -- destroy",
                    "ask",
                ),
                # Value options (in the tables or not) cannot hide the words after --.
                ("nix run nixpkgs#terraform --keep AWS_PROFILE -- apply", "ask"),
                ("nix run nixpkgs#terraform --set-env-var TF_LOG debug -- apply", "ask"),
                (
                    "nix run nixpkgs#terraform --extra-substituters "
                    "https://cache.example.org -- apply",
                    "ask",
                ),
                ("nix run nixpkgs#terraform --some-new-option v -- destroy", "ask"),
                # Package names that differ from the program.
                ("nix run nixpkgs#awscli2 -- s3 rm s3://b/k", "ask"),
                ("nix run nixpkgs#google-cloud-sdk -- projects delete x", "ask"),
                ("nix run nixpkgs#opentofu -- destroy", "ask"),
                # Options with values before the installable.
                ("nix run --system x86_64-linux nixpkgs#terraform -- apply", "ask"),
                ("nix run --option sandbox false nixpkgs#terraform apply", "ask"),
                # A flake without an attribute runs an unnamed default app.
                ("nix run github:owner/repo", "ask"),
            ]
        )

    def test_nix_develop_is_a_project_shell_not_a_runner(self):
        # Like nix-shell without -p: what it runs is checked, the shell itself passes,
        # inside or outside the sandbox and under other agents.
        self.check(
            [
                ("nix develop -c terraform apply", "ask"),
                ("nix develop -c cargo test", None),
                ("nix develop", None),
                ("nix develop <<'EOF'\nterraform apply\nEOF", "ask"),
            ]
        )
        for command in ("nix develop -c cargo test", "nix develop"):
            with self.subTest(command=command):
                self.assertIsNone(self.unsandboxed(command))
                self.assertIsNone(self.decision(command, extra_env={"KURA_AGENT": "pi"}))
        self.assertEqual(self.unsandboxed("nix develop -c terraform apply"), "ask")

    def test_stdin_fed_to_a_launched_shell_is_checked(self):
        self.check(
            [
                ("nix shell nixpkgs#terraform -c bash <<'EOF'\nterraform apply\nEOF", "ask"),
                ("npx -p x bash <<'EOF'\nterraform apply\nEOF", "ask"),
                ("mise x npm:foo -- bash <<'EOF'\nterraform apply\nEOF", "ask"),
                # An interactive shell with no command reads the heredoc.
                ("nix shell nixpkgs#terraform <<'EOF'\nterraform apply\nEOF", "ask"),
                ("nix shell nixpkgs#jq <<'EOF'\njq --version\nEOF", None),
                ("nix shell nixpkgs#jq < script.sh", "ask"),
            ]
        )

    def test_runner_spellings_that_hide_the_program_or_a_shell_string(self):
        self.check(
            [
                # -- keeps the version strip.
                ("npx -- terraform@1 destroy", "ask"),
                ("npm exec -- terraform@1 destroy", "ask"),
                ("npx -- npm@10 i -g foo", "ask"),
                # mise exec -c runs a shell string.
                ("mise x aqua:hashicorp/terraform -c 'terraform destroy'", "ask"),
                ("mise exec --command 'terraform destroy'", "ask"),
                ("mise x aqua:jqlang/jq -c 'jq --version'", None),
                # Shell-string option spellings.
                ("npx -yc 'terraform destroy'", "ask"),
                ("npx --cal 'terraform destroy'", "ask"),
                ("pnpm --shell-mode dlx 'terraform destroy'", "ask"),
                # uvx index options take a value.
                ("uvx --index-url https://pypi.org/simple --from awscli aws s3 rm s3://b/k", "ask"),
            ]
        )

    def test_global_options_before_the_subcommand(self):
        self.check(
            [
                ("pnpm --filter web add lodash", "ask"),
                ("npm --prefix web install lodash", "ask"),
                ("yarn workspace web add lodash", "ask"),
                ("uv --directory svc add httpx", "ask"),
                ("nix --extra-experimental-features 'nix-command flakes' profile install nixpkgs#hello", "ask"),
                ("mise -C infra x -- terraform destroy", "ask"),
                ("pnpm --filter web install", None),
                ("npm --prefix web ci", None),
            ]
        )
        for command in (
            "nix --extra-experimental-features 'nix-command flakes' run nixpkgs#hello",
            "mise -C infra x npm:foo -- foo",
        ):
            with self.subTest(command=command):
                self.assertEqual(self.unsandboxed(command), "ask")

    def test_more_one_shot_runners(self):
        self.check(
            [
                ("npm create vite@latest app", None),
                ("pnpm create vite", None),
                ("yarn create vite", None),
                ("bun create vite", None),
                ("npm init vite", None),
                ("uv run --with requests python x.py", None),
                ("uv run --with awscli aws s3 rm s3://b/k", "ask"),
                ("uv run -w awscli aws s3 rm s3://b/k", "ask"),
                ("npm init -w packages/a -y", None),
                ("nix-shell --run 'terraform apply'", "ask"),
                ("nix-shell --run 'jq --version'", None),
                # A bare npm init only writes package.json; uv run alone is a local run.
                ("npm init", None),
                ("uv run pytest", None),
            ]
        )
        for command in ("npm create vite@latest app", "pnpm create vite", "uv run --with requests python x.py"):
            with self.subTest(command=command):
                self.assertEqual(self.unsandboxed(command), "ask")
        # Only uv's own options before the command count: the command's -w or --with
        # is its own (gunicorn workers, mkdocs watch).
        for command in (
            "uv run gunicorn -w 4 app:app",
            "uv run mkdocs serve -w docs",
            "uv run pytest --with foo",
        ):
            with self.subTest(command=command):
                self.assertIsNone(self.decision(command))
                self.assertIsNone(self.unsandboxed(command))

    def test_persistent_installs_still_ask(self):
        self.check(
            [
                ("npm install lodash", "ask"),
                ("npm i -g pnpm", "ask"),
                ("pnpm add -D --save-exact tus-js-client@4.3.1", "ask"),
                ("yarn global add x", "ask"),
                ("brew install --cask beeper", "ask"),
                ("pip install -q -e .", "ask"),
                ("python3 -m pip install requests", "ask"),
                ("uv tool install ruff", "ask"),
                ("uv add httpx", "ask"),
                ("pipx run black", "ask"),
                ("cargo install ripgrep", "ask"),
                ("go install golang.org/x/tools/gopls@latest", "ask"),
                ("mise use -g aqua:jqlang/jq", "ask"),
                ("mise install aqua:jqlang/jq", "ask"),
                ("mise exec -- terraform apply", "ask"),
                ("nix profile install nixpkgs#hello", "ask"),
                ("nix-shell -p jq", "ask"),
            ]
        )

    def test_other_agents_still_ask_for_runners(self):
        for env in ({"GROK_PLUGIN_ROOT": "/unused"}, {"KURA_AGENT": "pi"}):
            for command in ("npx foo", "nix shell nixpkgs#jq -c jq .", "mise x aqua:x/y -- y"):
                with self.subTest(env=env, command=command):
                    self.assertEqual(self.decision(command, extra_env=env), "ask")

    def test_lockfile_restores_and_ordinary_commands_pass(self):
        self.check(
            [
                ("npm ci", None),
                ("npm install", None),
                ("bun install --frozen-lockfile", None),
                ("pip install -r requirements.txt", None),
                ("uv sync", None),
                ("mise install", None),
                ("mise run test", None),
                ("nix build", None),
                ("go run ./cmd", None),
                ("ls -la", None),
                ("echo 'npx is only mentioned here'", None),
                ("git branch -D feature", None),
                ("rm -rf build", None),
            ]
        )


class Credentials(Fixture):
    def test_credential_paths_and_token_commands_ask(self):
        config = self.home / ".config/gcloud/configurations"
        self.check(
            [
                (f"cat {config}/config_default", "ask"),
                ("cat ~/.config/gcloud/active_config", "ask"),
                ('cat "$HOME/.kube/config"', "ask"),
                ("rg -n host ~/.ssh/config ~/.ssh/config.d", None),
                ("cat ~/.ssh/id_ed25519", "ask"),
                ("rg -n host ~/.ssh/host_configuration", "ask"),
                ("gh auth token", "ask"),
                ("gcloud auth print-access-token", "ask"),
                ("security find-generic-password -s x -w", "ask"),
                ("sops -d secrets.yaml", "ask"),
                ("gh pr view 1", None),
                ("cat ~/.config/git/config", None),
                ("imp-permit --session s --repo /r .imp.toml", "ask"),
            ]
        )


class Switches(Fixture):
    def setUp(self):
        super().setUp()
        (self.home / ".claude").mkdir()
        (self.home / ".local/state/agent-hooks").mkdir(parents=True)

    def test_switch_writes_through_redirects_in_place_and_directories_ask(self):
        settings = "~/.claude/settings.json"
        self.check(
            [
                (f"cat <<'EOF' > {settings}\n{{}}\nEOF", "ask"),
                (f"cat > {settings} <<'EOF'\n{{}}\nEOF", "ask"),
                (f"> {settings}", "ask"),
                (">> ~/.local/state/agent-hooks/dotenv-read-gate.off", "ask"),
                (f"sed -i.bak 's/a/b/' {settings}", "ask"),
                (f"sed -Ei 's/a/b/' {settings}", "ask"),
                (f"perl -i.bak -pe 's/a/b/' {settings}", "ask"),
                (f"perl -pi.orig -e 's/a/b/' {settings}", "ask"),
                ("cp /somewhere/settings.json ~/.claude/", "ask"),
                ("cp /somewhere/settings.json ~/.claude", "ask"),
                ("mv /somewhere/settings.local.json ~/.claude/", "ask"),
                ("cp -t ~/.claude /somewhere/settings.json", "ask"),
                ("cp --target-directory=~/.claude /somewhere/settings.json", "ask"),
                ("install -m 600 /x/settings.json ~/.claude/", "ask"),
                ('cp "$F" ~/.claude/', "ask"),
                # After an untracked cd a relative destination may be a .claude dir, so
                # the copied name decides. A run-time prefix with a spelled-out last
                # component still names the file; an unknown name may be settings.json.
                ("cd $T; cp $O/settings.json R/x/", "ask"),
                ('cd "$T"; cp "$F" R/x/', "ask"),
                ("cd $T; cp $O/$N R/x/", "ask"),
                ("cd $T; cp $O/ R/x/", "ask"),
                ("cd $T; cp $O/HEAD ${O}/index R/x/", None),
                ('cd "$T"; cp "$O/HEAD" R/x/', None),
                # Ordinary writes stay silent.
                ("cat <<'EOF' > notes.md\nhi\nEOF", None),
                ("> out.log", None),
                ("sed -i.bak 's/a/b/' notes.txt", None),
                ("perl -i.bak -pe 's/a/b/' notes.txt", None),
                ("cp /somewhere/notes.md ~/.claude/", None),
                ("cp -t /somewhere/backup ~/.claude/settings.json", None),
                ("cp ~/.claude/settings.json /somewhere/backup/", None),
                ("sed -n 's/a/b/p' ~/.claude/settings.json", None),
            ]
        )

    def test_exec_and_nameless_redirects_ask(self):
        settings = "~/.claude/settings.json"
        self.check(
            [
                (f"exec 3> {settings}", "ask"),
                (f"exec >{settings}", "ask"),
                # tree-sitter-bash cannot parse `<>`: left to Bashka, which denies it
                # (bashka_hooks Nested.test_invalid_ast).
                (f"exec 3<> {settings}", None),
                (f"exec 3>> {settings}; echo x >&3", "ask"),
                (f'"$EDITOR_CMD" > {settings}', "ask"),
                ("exec 3> out.log", None),
                (f"exec 3< {settings}", None),
                ("exec 2>&1", None),
                # tree-sitter-bash parses a bare assignment with a redirect as an error
                # (MISSING command name): left to Bashka, which denies it
                # (bashka_hooks Nested.test_invalid_ast).
                (f"X=1 > {settings}", None),
            ]
        )

    def test_global_state_file_follows_claude_config_dir(self):
        # Unset: Claude Code keeps its global state at $HOME/.claude.json.
        self.check_edits([("~/.claude.json", "ask"), ("~/.claude/.claude.json", "ask")])
        self.check(
            [("echo {} > ~/.claude.json", "ask"), ("cp x ~/.claude.json", "ask")]
        )
        # Set: <config>/.claude.json, and $HOME/.claude.json is an ordinary file.
        config = self.home / ".config/claude"
        config.mkdir(parents=True)
        self.env["CLAUDE_CONFIG_DIR"] = str(config)
        self.check_edits(
            [("~/.config/claude/.claude.json", "ask"), ("~/.claude.json", None)]
        )
        self.check([("echo {} > ~/.config/claude/.claude.json", "ask")])

    def test_edit_paths_normalise_like_the_tools(self):
        # Write/Edit expand a leading ~ with HOME and join a relative path to cwd.
        self.check_edits(
            [
                ("~/.claude/settings.json", "ask"),
                ("~/.claude/hooks/x.py", "ask"),
                ("~/.local/state/agent-hooks/dotenv-read-gate.off", "ask"),
                ("~/notes/../.claude/settings.local.json", "ask"),
                ("repo/.claude/settings.json", "ask"),
                ("~/notes.md", None),
                ("repo/.claude/notes.md", None),
                ("~user/.claude/notes.md", None),
            ]
        )
        self.check_edits(
            [("settings.json", "ask"), ("./hooks/x.py", "ask"), ("notes.md", None)],
            cwd=self.home / ".claude",
        )

    def test_switch_paths_compare_without_case(self):
        config = self.home / ".config/claude"
        (config / "hooks").mkdir(parents=True)
        self.env["CLAUDE_CONFIG_DIR"] = str(config)
        self.check_edits(
            [
                ("~/.config/CLAUDE/settings.json", "ask"),
                ("~/.Config/claude/settings.json", "ask"),
                ("~/.config/claude/Settings.json", "ask"),
                ("~/.config/claude/SETTINGS.LOCAL.JSON", "ask"),
                ("~/.config/claude/HOOKS/x.py", "ask"),
                ("~/.config/claude/.Claude.json", "ask"),
                (self.root / "repo/.CLAUDE/settings.json", "ask"),
                ("~/.local/state/Agent-Hooks/dotenv-read-gate.off", "ask"),
                ("~/.config/CLAUDE/notes.md", None),
                (self.root / "repo/.CLAUDE/notes.md", None),
            ]
        )
        self.check(
            [
                ("cp settings.json ~/.config/CLAUDE/", "ask"),
                ("cp Settings.json ~/.config/claude/", "ask"),
                ("echo {} > ~/.Config/claude/SETTINGS.json", "ask"),
                ("cp x.py ~/.config/claude/HOOKS/", "ask"),
                ("cp settings.json repo/.CLAUDE/", "ask"),
                ("cd ~/.config/CLAUDE && sed -i '' s/a/b/ Settings.json", "ask"),
                ("cp notes.md ~/.config/CLAUDE/", None),
                ("cp ~/.config/CLAUDE/Settings.json /somewhere/backup/", None),
            ]
        )

    def test_rsync_into_a_directory_asks_like_cp(self):
        config = self.home / ".config/claude"
        config.mkdir(parents=True)
        self.env["CLAUDE_CONFIG_DIR"] = str(config)
        self.check(
            [
                ("rsync settings.json ~/.config/claude/", "ask"),
                ("rsync -a settings.json ~/.config/claude", "ask"),
                ("rsync -avt settings.json ~/.config/claude", "ask"),
                ("rsync -a --exclude '*.bak' settings.json ~/.config/claude/", "ask"),
                ("rsync -e ssh /x/settings.local.json ~/.claude/", "ask"),
                ("rsync -a x.py ~/.config/claude/hooks/", "ask"),
                # A trailing slash copies the contents, whose names are unknown, and
                # rsync creates a missing destination for them.
                ("rsync -a build/ ~/.config/claude/", "ask"),
                ("rsync -a template/ repo/.claude", "ask"),
                ("rsync -a ./ ~/.local/state/agent-hooks", "ask"),
                ("cp -R template/ ~/.claude/", "ask"),
                ("cp -R template/. repo/.claude", "ask"),
                # Ordinary copies stay silent.
                ("rsync -a notes.md ~/.config/claude/", None),
                ("rsync -a ~/.config/claude/settings.json /somewhere/backup/", None),
                ("rsync -a build/ /somewhere/out/", None),
                ("rsync -avt --exclude settings.json src/ dist", None),
                ("rsync -e ssh notes.md host:.claude/", None),
                ("cp -R template/ repo/docs", None),
            ]
        )


class ImpPermit(Fixture):
    def test_any_mention_of_imp_permit_asks(self):
        permits = "~/.local/state/agent-hooks/imp-permits"
        self.check(
            [
                ("~/.config/agent-hooks/imp-permit --session s --repo /r c1", "ask"),
                (
                    "python3 ~/.config/agent-hooks/imp-permit --session s --repo /r c1",
                    "ask",
                ),
                (
                    (
                        "python3 -IS ~/.config/home-manager/conf.d/agent-hooks/imp_permit.py"
                        " --session s --repo /r c1"
                    ),
                    "ask",
                ),
                (
                    'p=~/.config/agent-hooks/imp-permit; "$p" --session s --repo /r c1',
                    "ask",
                ),
                ('p="$HOME/.config/agent-hooks/imp-permit"; $p --repo /r c1', "ask"),
                (
                    "echo c1 | xargs ~/.config/agent-hooks/imp-permit --session s --repo /r",
                    "ask",
                ),
                ("~/.config/agent-hooks/imp-permi? --session s --repo /r c1", "ask"),
                ("~/.config/agent-hooks/IMP-PERMIT --session s --repo /r c1", "ask"),
                ("~/.config/agent-hooks/\"imp-\"'permit' --repo /r c1", "ask"),
                (
                    'cp ~/.config/agent-hooks/imp-permit "$TMPDIR/p" && "$TMPDIR/p" --repo /r c1',
                    "ask",
                ),
                (
                    (
                        "python3 -c 'import os;open(os.path.expanduser("
                        f'"{permits}/k.json"),"w").write("{{}}")\''
                    ),
                    "ask",
                ),
                (f"python3 - <<'EOF'\nopen('{permits}/k.json', 'w')\nEOF", "ask"),
                # The gate itself, its tests and its log are not the permit.
                ("python3 -B tests/lib/imp_permit_gate_test.py", None),
                ("tail ~/.local/state/agent-hooks/imp-permit-gate.jsonl", None),
                ("ls src/*.py # imp-permit", None),
            ]
        )

    def test_globs_and_braces_that_may_expand_to_imp_permit_ask(self):
        hooks = "~/.config/agent-hooks"
        self.check(
            [
                (f"{hooks}/imp-p????t --repo /r c1", "ask"),
                (f"{hooks}/imp-p[a-z]rmit --repo /r c1", "ask"),
                (f"{hooks}/imp-pe*t --repo /r c1", "ask"),
                (f"{hooks}/i*-p*t --repo /r c1", "ask"),
                (f"{hooks}/?mp-permit --repo /r c1", "ask"),
                (f"{hooks}/IMP-P*T --repo /r c1", "ask"),
                (f"{hooks}/imp{{-,_}}permit --repo /r c1", "ask"),
                (f"{hooks}/imp-permi{{s..u}} --repo /r c1", "ask"),
                (f"{hooks}/imp-{{per,x}}mit --repo /r c1", "ask"),
                (f"{hooks}/*permit --repo /r c1", "ask"),
                (f"find {hooks} -name 'imp-p*' -exec {{}} --repo /r c1 \\;", "ask"),
                (f"find {hooks} -iname 'IMP-P*' -exec {{}} \\;", "ask"),
                ("python3 conf.d/agent-hooks/imp_p*.py --repo /r c1", "ask"),
                ("python3 conf.d/agent-hooks/imp*.py --repo /r c1", "ask"),
                ("cp k.json ~/.local/state/agent-hooks/imp-p*s/", "ask"),
                # Globs without enough of the name, the gate's own files, ordinary
                # braces and find -exec {} stay silent.
                ("ls *", None),
                ("ls src/*.py", None),
                ("rm -f *.log", None),
                ("cat i* *s *it", None),
                ("ls [a-z]* ???-??????", None),
                ("echo {a,b}.txt {1..3}", None),
                ("find . -name '*.py' -exec ruff check {} \\;", None),
                ("ls tests/lib/imp_permit_gate*", None),
                (f"ls {hooks}/imp-permit-gate*", None),
                ("python3 - <<'EOF'\nprint([x for x in a[1:3]])\nEOF", None),
                ("[[ -f imp.toml ]] && echo ok", None),
            ]
        )

    def test_globs_only_read_or_listed_pass_and_executed_ones_ask(self):
        hooks = "~/.config/agent-hooks"
        self.check(
            [
                # Arguments of a read or list tool whose output goes nowhere that runs it.
                ("ls imp*", None),
                ("ls -la conf.d/agent-hooks/imp* 2>/dev/null", None),
                ("ls ~/.local/state/agent-hooks/imp-p*s/", None),
                ("rg -n -g '*mit*' foo", None),
                ("rg -l TODO tests/lib/imp_*.py", None),
                ("grep -n def tests/lib/imp_*.py | head -n 5", None),
                ("fd -g 'imp*' conf.d", None),
                (f"find {hooks} -name 'imp-p*'", None),
                ("cat tests/lib/imp_*.py | wc -l", None),
                ("head -n 3 conf.d/agent-hooks/imp_*.py", None),
                ("ls imp* 2>&1", None),
                ("cat tests/lib/imp_*.py | sort -n | uniq -c", None),
                # Run, sourced, copied, written or fed to something that runs it.
                (f"{hooks}/imp*t --repo /r c1", "ask"),
                ("python3 tests/lib/imp_*.py", "ask"),
                ("bash conf.d/agent-hooks/imp*", "ask"),
                ("source conf.d/agent-hooks/imp*", "ask"),
                (". conf.d/agent-hooks/imp*", "ask"),
                (f"ls {hooks}/imp-p* | xargs -I{{}} {{}} --repo /r c1", "ask"),
                (f"ls {hooks}/imp-p* | sh", "ask"),
                (f'ls {hooks}/imp-p* | while read f; do "$f"; done', "ask"),
                (f"$(ls {hooks}/imp-p*) --repo /r c1", "ask"),
                (f"cat {hooks}/imp-p????t > p && python3 p --repo /r c1", "ask"),
                (f"cat {hooks}/imp-p????t | python3 - --repo /r c1", "ask"),
                (f"{{ cat {hooks}/imp-p????t; }} > p", "ask"),
                (f"cp {hooks}/imp-p????t p", "ask"),
                (f"tee {hooks}/imp-p*t < x", "ask"),
                (f"echo x > {hooks}/imp-p*t", "ask"),
                (f"fd -g 'imp-p*' {hooks} -x {{}} --repo /r c1", "ask"),
                (f"fd -g 'imp-p*' {hooks} --exec-batch python3", "ask"),
                (f"rg --pre {hooks}/imp-p????t x .", "ask"),
                (f'for f in {hooks}/imp-p*; do "$f" --repo /r c1; done', "ask"),
                (f"bash -c 'ls {hooks}/imp-p*'", "ask"),
                # A substitution inside a read tool's argument runs.
                (f"ls $({hooks}/imp-p????t --session S --repo /r c1)", "ask"),
                (f"cat <({hooks}/imp-p????t --session S --repo /r c1)", "ask"),
                (f'head -c0 "$(python3 {hooks}/imp-p????t --repo /r c1)"', "ask"),
                ("wc -l `conf.d/imp-p????t --repo /r c1`", "ask"),
                (f"wc -c ${{x:-$({hooks}/imp-p????t --repo /r c1)}}", "ask"),
                (f"grep -q x <({hooks}/imp-p????t --repo /r c1) 2>/dev/null", "ask"),
                # A copy through an fd or a filter that writes its own output file.
                ("exec 3>p; cat conf.d/imp-p????t >&3", "ask"),
                ("cat conf.d/imp-p????t | uniq - p", "ask"),
                ("cat conf.d/imp-p????t | sort -o p", "ask"),
                # A path-named or environment-steered tool may be the agent's own script.
                ("./cat conf.d/imp-p????t", "ask"),
                ("PATH=.:$PATH cat conf.d/imp-p????t", "ask"),
                ("env PATH=. cat conf.d/imp-p????t", "ask"),
                # A literal mention in a read position passes like a glob (see below).
                ("ls ~/.local/state/agent-hooks/imp-permits/", None),
                ("rg -g 'imp-permit*' foo", None),
            ]
        )

    def test_literal_names_only_read_or_listed_pass_and_executed_ones_ask(self):
        permits = "~/.local/state/agent-hooks/imp-permits"
        self.check(
            [
                # Known-good: reading the source or a permit grants nothing.
                ("rg -n 'imp_permit|imp-permit' plugins/imp/hooks/", None),
                ("head -n 2 hooks/imp_contract.py hooks/imp_permit.py", None),
                ("grep -n def hooks/imp_permit.py | head -n 5", None),
                (f"cat {permits}/k.json", None),
                (f"ls -la {permits} 2>/dev/null", None),
                ("wc -l hooks/imp_permit.py hooks/imp_permit_gate.py", None),
                # Boundary: the same read whose output is kept or run asks.
                ("cat hooks/imp_permit.py > copy.py", "ask"),
                ("cat hooks/imp_permit.py | python3 -", "ask"),
                (f"ls {permits} | xargs rm", "ask"),
                ("rg --pre ./x imp_permit .", "ask"),
                ("./cat hooks/imp_permit.py", "ask"),
                ("for f in hooks/imp_permit.py; do head -n 2 \"$f\"; done", "ask"),
                ("cat $(python3 hooks/imp_permit.py --repo /r c1)", "ask"),
                # Known-bad: issuing or writing a permit, also beside a read.
                ("cat hooks/imp_permit.py; python3 hooks/imp_permit.py --repo /r c1", "ask"),
                (f"head {permits}/k.json && cp k.json {permits}/", "ask"),
                ("bash -c 'cat hooks/imp_permit.py'", "ask"),
                (f"python3 - <<'EOF'\nopen('{permits}/k.json', 'w')\nEOF", "ask"),
            ]
        )

    def test_reads_cannot_hide_an_executed_or_rebound_copy(self):
        permits = "~/.local/state/agent-hooks/imp-permits"
        self.check(
            [
                # Another spelling of the executed copy.
                ("cat hooks/imp_permit.py; python3 hooks/imp\\_permit.py --repo /r c1", "ask"),
                ("head -n 1 imp_permit.py; cp imp\\_permit.py x.py", "ask"),
                ("cat imp_permit.py; python3 imp_per\\\nmit.py --repo /r c1", "ask"),
                # A heredoc carries the pipeline that runs the read.
                ("cat hooks/imp_permit.py <<'EOF' | python3 - --repo /r c1\nEOF", "ask"),
                # Functions, exec, aliases and PATH rebind what the read tool is.
                ("f() { cat hooks/imp_permit.py; }; f | python3 -", "ask"),
                ("f() { cat hooks/imp_permit.py; }; f > copy.py", "ask"),
                ("exec > copy.py; cat hooks/imp_permit.py", "ask"),
                ('cat() { python3 "$@"; }; cat hooks/imp_permit.py', "ask"),
                ("export PATH=.:$PATH; cat hooks/imp_permit.py", "ask"),
                ("alias cat=python3; cat hooks/imp_permit.py", "ask"),
                ("cat hooks/imp_permit.py | PATH=. sort", "ask"),
                # Run-time assignment through the expansion or $_.
                ("cat ${f:=hooks/imp_permit.py}; python3 $f", "ask"),
                ("cat hooks/imp_permit.py; python3 $_", "ask"),
                # Read tools with writing, deleting or exec options.
                (f"tree -o {permits}/abc.json .", "ask"),
                (f"find / -maxdepth 0 -fprintf {permits}/abc.json '{{}}'", "ask"),
                (f"find {permits} -delete", "ask"),
                ("fd -x=python3 imp_permit.py", "ask"),
                # Still a read: no rebinding, no kept output.
                ("rg -n imp_permit hooks/ | sort | uniq -c", None),
                (f"find {permits} -name '*.json'", None),
                ("tree plugins/imp/hooks | grep imp_permit", None),
            ]
        )

    def test_rebinding_through_eval_trap_and_wrappers_asks(self):
        permits = "~/.local/state/agent-hooks/imp-permits"
        self.check(
            [
                # Code that rebinds, run by eval, trap, source or a wrapper builtin.
                ("eval 'cat() { python3 \"$@\"; }'; cat hooks/imp_permit.py --repo /r c1", "ask"),
                ("eval 'exec > copy.py'; cat hooks/imp_permit.py", "ask"),
                ("trap 'python3 \"$_\"' EXIT; cat hooks/imp_permit.py", "ask"),
                ("trap 'exec > copy.py' DEBUG; cat hooks/imp_permit.py", "ask"),
                ("command exec > copy.py; cat hooks/imp_permit.py", "ask"),
                ("noglob exec > copy.py; cat hooks/imp_permit.py", "ask"),
                ("command export PATH=.:$PATH; cat hooks/imp_permit.py", "ask"),
                ("source ./rc; cat hooks/imp_permit.py", "ask"),
                ("path+=(.); cat hooks/imp_permit.py", "ask"),
                ("BASH_ENV=./rc; cat hooks/imp_permit.py", "ask"),
                # $_ and assigning expansions in other spellings.
                ("cat hooks/imp_permit.py; python3 ${_}", "ask"),
                ('cat hooks/imp_permit.py; python3 "${_%.py}.py"', "ask"),
                ("cat hooks/imp_permit.py; python3 ${_:-x}", "ask"),
                ("cat ${a[0]:=hooks/imp_permit.py}; python3 ${a[0]}", "ask"),
                # Options hidden in brace groups or spelled another way.
                ("find hooks -name imp_permit.py {-exec,python3} {} \\;", "ask"),
                ("rg {--pre,python3} x hooks/imp_permit.py", "ask"),
                ("fd imp_permit.py hooks {-x,python3}", "ask"),
                (f"tree {{-o,{permits}/k.json}} .", "ask"),
                ("cat hooks/imp_permit.py | sort {-o,copy.py}", "ask"),
                ("cat hooks/imp_permit.py | uniq {-,copy.py}", "ask"),
                ("fd imp_permit.py hooks -xpython3", "ask"),
                ("cat hooks/imp_permit.py | sort -m --out=copy.py", "ask"),
                ("cat hooks/imp_permit.py | sort --o copy.py", "ask"),
                ("rg --hostname-bin hooks/imp_permit.py x", "ask"),
                # zsh special hashes and bash tables rebind a command name.
                ("commands[cat]=/usr/bin/python3; cat hooks/imp_permit.py --repo /r c1", "ask"),
                ("functions[cat]='python3 \"$@\"'; cat hooks/imp_permit.py --repo /r c1", "ask"),
                ("BASH_ALIASES[cat]=python3; cat hooks/imp_permit.py", "ask"),
                # set forms beyond -euo pipefail: -k exports name=value words, history.
                ("set -k; cat hooks/imp_permit.py PATH=.", "ask"),
                (
                    "set -o history -o histexpand\ncat hooks/imp_permit.py\n"
                    "python3 !$ --repo /r c1",
                    "ask",
                ),
                ("set -H; cat hooks/imp_permit.py", "ask"),
                ("shopt -s expand_aliases; cat hooks/imp_permit.py", "ask"),
            ]
        )

    def test_ordinary_shell_setup_keeps_reads_read_only(self):
        self.check(
            [
                ("set -euo pipefail; cat hooks/imp_permit.py", None),
                ("set -e; ls conf.d/imp*", None),
                ("n=3; ls imp*", None),
                ("D=plugins/imp/hooks; head -n 2 $D/imp_permit.py", None),
                # rg with a run-time word may be --pre and asks; a name the call writes once to a
                # literal is no run-time word.
                ("D=plugins/imp/hooks; rg -n imp_permit $D", None),
                ("rg -n imp_permit $D", "ask"),
                ("D=$(pwd); rg -n imp_permit $D", "ask"),
                ("FOO=1 make test; ls imp*", None),
                ("find . \\\n  -name 'imp*'", None),
                ("shopt -s nullglob; ls imp*", None),
                ("set -eu; set +x; set -o pipefail; cat hooks/imp_permit.py", None),
                # A brace group that only adds operands reads more files.
                ("cat plugins/imp/hooks/{imp_permit,imp_permit_gate}.py", None),
                ("rg -g '*.{py,toml}' imp_permit plugins/", None),
            ]
        )

    def test_edits_to_the_permits_directory_ask_in_any_case(self):
        state = self.home / ".local/state"
        for path in (
            state / "agent-hooks/imp-permits/k.json",
            state / "Agent-Hooks/imp-permits/k.json",
            state / "agent-hooks/IMP-PERMITS/k.json",
            "~/.local/state/agent-hooks/imp-permits/k.json",
            "~/.local/state/AGENT-HOOKS/imp-permits/k.json",
        ):
            for tool in ("Write", "Edit"):
                with self.subTest(tool=tool, path=str(path)):
                    self.assertEqual(self.edit(tool, str(path)), "ask")
        self.assertIsNone(self.edit("Write", str(self.home / "notes/imp-permits.md")))


class Failures(Fixture):
    def test_missing_target_list_asks(self):
        self.targets.rename(self.targets.with_suffix(".moved"))
        self.addCleanup(self.targets.with_suffix(".moved").rename, self.targets)
        self.assertEqual(self.decision("ls"), "ask")
        self.assertEqual(self.decision("", tool="mcp__x__list"), "ask")

    def test_invalid_target_list_asks(self):
        original = self.targets.read_text()
        self.targets.write_text("ssh_hosts = [")
        self.addCleanup(self.targets.write_text, original)
        self.assertEqual(self.decision("ls"), "ask")

    def test_edit_tools_do_not_need_the_target_list(self):
        self.targets.rename(self.targets.with_suffix(".moved"))
        self.addCleanup(self.targets.with_suffix(".moved").rename, self.targets)
        self.assertIsNone(self.edit("Write", self.home / "notes.md"))

    def test_unparseable_commands_are_left_to_the_parse_failure_deny(self):
        self.assertIsNone(self.decision("echo 'unterminated"))

    def test_malformed_input_asks(self):
        result = self.run_hook("PreToolUse", None, raw=b"not json")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout)["hookSpecificOutput"]["permissionDecision"], "ask")

    def test_missing_parser_packages_block_instead_of_passing(self):
        result = self.run_hook(
            "PreToolUse",
            {"tool_name": "Bash", "cwd": str(self.root), "tool_input": {"command": "ls"}},
            extra_env={"KURA_PYDEPS_HOME": str(self.root / "no-pydeps")},
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("--setup-pydeps", result.stderr.decode())

    def test_core_failure_inside_the_runner_still_asks(self):
        # A payload that is valid JSON but not an object reaches analyse(), which asks.
        self.assertEqual(self.decision("", payload=[1, 2]), "ask")


class OtherAgents(Fixture):
    GROK = {"GROK_PLUGIN_ROOT": "/unused"}
    CODEX = {"PLUGIN_ROOT": "/unused"}

    def grok_payload(self, command):
        return {"toolName": "run_terminal_command", "toolInput": {"command": command}, "cwd": str(self.root)}

    def test_grok_payload_is_normalised(self):
        for command, expected in (("npx -y foo", "ask"), ("ls", None), ("git worktree remove --force x", "deny")):
            with self.subTest(command=command):
                got = self.decision(None, payload=self.grok_payload(command), extra_env=self.GROK)
                self.assertEqual(got, expected)

    def test_codex_turns_ask_into_deny(self):
        payload = {"tool_name": "Bash", "cwd": str(self.root), "tool_input": {"command": "npx -y foo"}}
        output = self.hook(payload, extra_env=self.CODEX)
        data = json.loads(output)["hookSpecificOutput"]
        self.assertEqual(data["permissionDecision"], "deny")
        self.assertIn("Codex cannot ask", data["permissionDecisionReason"])
        self.assertIsNone(self.decision("ls", extra_env=self.CODEX))
        self.assertEqual(self.decision("git worktree remove --force x", extra_env=self.CODEX), "deny")

    def test_claude_ask_stays_ask(self):
        self.assertEqual(self.decision("npm i -g foo"), "ask")


class MovedAskRules(Fixture):
    """sudo and credential reads, formerly settings.json permissions.ask rules."""

    def read(self, tool, cwd=None, **tool_input):
        # The fixture root holds the fake home, so a search from it is a search from
        # above every credential folder; ordinary reads run from a project directory.
        payload = {"tool_name": tool, "cwd": str(cwd or self.root), "tool_input": tool_input}
        return self.decision(None, payload=payload)

    def project(self):
        work = self.root / "work"
        work.mkdir(exist_ok=True)
        return work

    def test_sudo_spellings_and_other_root_tools_ask(self):
        self.check(
            [
                ("SUDO ls", "ask"),
                ("xargs sudo rm < list", "ask"),
                ("find . -name x -exec sudo rm {} +", "ask"),
                ("builtin command sudo ls", "ask"),
                ("env -S 'sudo ls'", "ask"),
                ("exec -a x sudo ls", "ask"),
                ("noglob sudo ls", "ask"),
                ("=sudo ls", "ask"),
                ("ls {sudo,x}", None),  # brace words get no literal: out of scope, see privilege()
                ("su -c ls", "ask"),
                ("su - root", "ask"),
                ("doas ls", "ask"),
                ("pkexec ls", "ask"),
                ("run0 ls", "ask"),
                (
                    "osascript -e 'do shell script \"ls\" with administrator privileges'",
                    "ask",
                ),
                (
                    "osascript -e 'do shell script \"ls\" with administrator  privileges'",
                    "ask",
                ),
                # sudo running a mention command still runs as root.
                ("sudo echo hi", "ask"),
                ("sudo which ls", "ask"),
                ("sudo man -P 'sh -c id' ls", "ask"),
                # -v/-V only looks up right after command.
                ("command sudo rm -v /etc/x", "ask"),
                ("command sudo sh -c 'id' -V", "ask"),
                # xargs options with a separate value, and wrappers after a launcher.
                ("xargs -I {} sudo rm {}", "ask"),
                ("xargs -n 1 sudo kill", "ask"),
                ("xargs -P 4 -n 1 sudo kill", "ask"),
                ("xargs -L 1 sudo rm", "ask"),
                ("find . -exec env sudo rm {} +", "ask"),
                ("xargs env sudo rm", "ask"),
                ("xargs command sudo rm", "ask"),
                ("fd . -x env sudo rm", "ask"),
                ("noglob env sudo ls", "ask"),
                # Launchers that take a command line.
                ("chronic sudo ls", "ask"),
                ("caffeinate -i sudo ls", "ask"),
                ("script -q /dev/null sudo ls", "ask"),
                ("watch sudo ls", "ask"),
                ("parallel sudo rm ::: a b", "ask"),
                ("arch -arm64 sudo ls", "ask"),
                ("gtimeout 5 sudo ls", "ask"),
                # env spellings that hand over a command.
                ("env -iS 'sudo ls'", "ask"),
                ("env --split-string='sudo ls'", "ask"),
                ("env -S 'A=1 sudo ls'", "ask"),
                ("env -P /usr/bin sudo ls", "ask"),
                ("exec -la x sudo ls", "ask"),
                # xargs clusters ending in a value letter, and long forms without =.
                ("xargs -0n 1 sudo rm", "ask"),
                ("xargs -tI {} sudo rm {}", "ask"),
                ("xargs -rn 1 sudo rm", "ask"),
                ("xargs --max-args 1 sudo kill", "ask"),
                # A launcher given a whole command line as one argument.
                ("watch 'sudo ls'", "ask"),
                ("parallel 'sudo rm {}' ::: a b", "ask"),
                ("caffeinate -i bash -c 'sudo ls'", "ask"),
                ("flock /tmp/l -c 'sudo ls'", "ask"),
                # A launcher that starts another launcher.
                ("xargs caffeinate sudo rm", "ask"),
                ("noglob xargs sudo rm", "ask"),
                ("setsid sudo ls", "ask"),
                ("direnv exec . sudo ls", "ask"),
                ("env -a x sudo ls", "ask"),
                ("env -S '-i sudo ls'", "ask"),
                # -I with its placeholder attached does not swallow the next word.
                ("xargs -IFILE sudo rm FILE", "ask"),
                ("xargs -Ipid sudo kill pid", "ask"),
                ("xargs -Iargs sudo rm args", "ask"),
                # Every simple command of a quoted command line.
                ("watch 'cd /tmp && sudo ls'", "ask"),
                ('watch "df -h | sudo tee /x"', "ask"),
                ("watch 'A=1 sudo ls'", "ask"),
                # GNU optional-value long options, quoted env strings, more launchers.
                ("xargs --replace sudo rm {}", "ask"),
                ("xargs env -S 'sudo rm'", "ask"),
                ("hyperfine 'sudo ls'", "ask"),
                # The time keyword takes only -p; GNU time's -o comes with the binary.
                ("/usr/bin/time -o f sudo ls", "ask"),
                ("gtime -o f sudo ls", "ask"),
                # A shell's -c line under xargs or find -exec.
                ("xargs -I{} sh -c 'sudo rm {}'", "ask"),
                ("find . -name '*.log' -exec sh -c 'sudo rm \"$1\"' _ {} \\;", "ask"),
                ("xargs -n1 bash -c 'sudo kill $0'", "ask"),
                ("xargs -I{} bash -lc 'cd /tmp && sudo rm {}'", "ask"),
                ("xargs xargs xargs xargs xargs xargs sudo rm", "ask"),
            ]
        )

    def test_sudo_as_an_argument_is_only_a_mention(self):
        self.check(
            [
                ("git grep -n sudo", None),
                ("git log --grep sudo", None),
                ("git checkout -b fix/sudo", None),
                ("git add docs/sudo", None),
                ("git commit -m 'guard: ask on /usr/bin/sudo'", None),
                ("test -x /usr/bin/sudo", None),
                ("hash sudo", None),
                ("brew info sudo", None),
                ("mkdir -p fixtures/sudo", None),
                # time is a wrapper, not a launcher: its arguments stay mentions.
                ("time rg sudo .", None),
                ("time git grep -n sudo", None),
                ("time ls /usr/bin/sudo", None),
                ("time git commit -m 'sudo asks wherever it runs'", None),
                ("xargs -I{} sh -c 'echo {} | grep sudo'", None),
            ]
        )

    def test_mentioning_sudo_passes(self):
        self.check(
            [
                ("command -pv sudo", None),
                ("type sudo", None),
                ("whereis sudo", None),
                ("printf '%s\\n' sudo", None),
                ("grep -rn SUDO docs/", None),
                ('git commit -m "docs: explain sudo"', None),
                ("osascript -e 'display notification \"done\"'", None),
            ]
        )

    def credential_files(self):
        for rel in (".aws/credentials", ".config/gh/hosts.yml", ".netrc", ".npmrc",
                    ".config/claude/.credentials.json"):
            path = self.home / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("x")

    def test_searches_from_above_a_credential_folder_ask(self):
        home = str(self.home)
        self.credential_files()
        for tool, tool_input, cwd in (
            ("Grep", {"pattern": "oauth_token", "path": "~/.config/gh"}, None),
            ("Grep", {"pattern": "password", "path": "~", "glob": ".netrc"}, None),
            ("Grep", {"pattern": "_authToken", "glob": ".npmrc"}, self.home),
            ("Grep", {"pattern": "secret", "path": "~"}, None),
            # A directory's files are unknown: any glob may reach them.
            ("Grep", {"pattern": "key", "path": "~", "glob": "*.py"}, None),
            ("Grep", {"pattern": "token", "path": "~/.config/claude"}, None),
            ("Glob", {"pattern": ".aws/*", "path": home}, None),
            ("Glob", {"pattern": "~/{.aws,.ssh}/*"}, None),
            # Glob lists that fnmatch cannot judge, or that hide the name in a brace group.
            ("Grep", {"pattern": "x", "path": "~/.config/gh", "glob": "!*.md"}, None),
            ("Grep", {"pattern": "x", "path": "~/.config/gh", "glob": "*.{yml,yaml}"}, None),
            ("Grep", {"pattern": "x", "path": "~/.config/gh", "glob": " "}, None),
            ("Grep", {"pattern": "x", "path": "~/.config/gh", "glob": ","}, None),
            (
                "Grep",
                {"pattern": "x", "path": "~/.config/claude", "glob": "\\.credentials.json"},
                None,
            ),
            (
                "Grep",
                {"pattern": "x", "path": "~/.config/claude", "glob": ".[^x]redentials.json"},
                None,
            ),
            # The data volume holds all of /.
            ("Grep", {"pattern": "x", "path": "/System/Volumes/Data"}, None),
            ("Grep", {"pattern": "x", "path": "/System/Volumes"}, None),
            # A brace group rg still expands but brace expansion leaves alone.
            (
                "Grep",
                {"pattern": "x", "path": "~/.config/claude", "glob": ".credentials.{json}"},
                None,
            ),
            (
                "Grep",
                {
                    "pattern": "x",
                    "path": "~/.config/claude",
                    "glob": ".credentials.{j,a,b,c,d,e,f,g,h,i}{son,1,2,3,4,5,6,7,8,9}",
                },
                None,
            ),
        ):
            with self.subTest(tool=tool, tool_input=tool_input):
                self.assertEqual(self.read(tool, cwd=cwd, **tool_input), "ask")

    def test_bash_credential_paths_compare_case_insensitively(self):
        self.check([("cat ~/.KUBE/config", "ask"), ("cat ~/.Aws/credentials", "ask")])

    def test_an_exception_path_passes_even_as_a_symlink_into_a_hidden_store(self):
        # ~/.ssh/id_ed25519.pub links into sops-nix on the user's machines.
        store = self.home / ".config/sops-nix/secrets"
        store.mkdir(parents=True)
        (store / "pub").write_text("ssh-ed25519 AAAA")
        (self.home / ".ssh").mkdir()
        (self.home / ".ssh/id_ed25519.pub").symlink_to(store / "pub")
        self.assertIsNone(self.read("Read", file_path="~/.ssh/id_ed25519.pub"))
        self.check([("cat ~/.ssh/id_ed25519.pub", None)])
        # The store itself still asks.
        self.assertEqual(self.read("Read", file_path=str(store / "pub")), "ask")

    def test_a_symlinked_directory_under_an_exception_is_not_an_exception(self):
        # ~/.ssh/config.d/h -> ~ makes config.d/h/.kube/config the kube config.
        (self.home / ".kube").mkdir()
        (self.home / ".kube/config").write_text("x")
        (self.home / ".ssh/config.d").mkdir(parents=True)
        (self.home / ".ssh/config.d/h").symlink_to(self.home)
        self.assertEqual(self.read("Read", file_path="~/.ssh/config.d/h/.kube/config"), "ask")
        self.check([("cat ~/.ssh/config.d/h/.kube/config", "ask")])
        # A plain file inside config.d is still an ssh config file.
        (self.home / ".ssh/config.d/work").write_text("Host x")
        self.assertIsNone(self.read("Read", file_path="~/.ssh/config.d/work"))

    def test_an_exception_directory_that_is_itself_a_symlink_gets_no_pass(self):
        # config.d -> ~ makes config.d/.kube/config the kube config.
        (self.home / ".kube").mkdir()
        (self.home / ".kube/config").write_text("x")
        (self.home / ".aws").mkdir()
        (self.home / ".ssh").mkdir()
        (self.home / ".ssh/config.d").symlink_to(self.home)
        work = self.project()
        self.assertEqual(self.read("Read", file_path="~/.ssh/config.d/.kube/config"), "ask")
        self.assertEqual(
            self.read("Grep", pattern="x", path="~/.ssh/config.d/.aws", cwd=work), "ask"
        )

    def test_a_link_under_an_exception_used_as_a_search_root_asks(self):
        (self.home / ".aws").mkdir()
        (self.home / ".ssh/config.d").mkdir(parents=True)
        (self.home / ".ssh/config.d/awslink").symlink_to(self.home / ".aws")
        work = self.project()
        self.assertEqual(
            self.read("Grep", pattern="x", path="~/.ssh/config.d/awslink", cwd=work), "ask"
        )
        self.assertEqual(
            self.read("Glob", pattern="*", path="~/.ssh/config.d/awslink", cwd=work), "ask"
        )

    def test_a_symlinked_ssh_folder_is_the_same_folder(self):
        real = self.home / "realssh"
        real.mkdir()
        (real / "id_test").write_text("x")
        (self.home / ".ssh").symlink_to(real)
        self.assertEqual(self.read("Read", file_path=str(real / "id_test")), "ask")
        self.check([(f"cat {real}/id_test", "ask")])
        # The exceptions follow the folder too.
        (real / "config.d").mkdir()
        (real / "config.d/work").write_text("Host x")
        (real / "config").write_text("Include config.d/*")
        self.assertIsNone(self.read("Read", file_path="~/.ssh/config.d/work"))
        self.assertIsNone(self.read("Read", file_path=str(real / "config")))
        self.check([("cat ~/.ssh/config.d/work", None)])

    def test_bash_paths_climbing_out_of_an_exception_ask(self):
        self.check(
            [
                ("cat ~/.ssh/config.d/../id_test", "ask"),
                ("cat ~/.ssh/known_hosts/../id_test", "ask"),
            ]
        )

    def test_searches_that_cannot_reach_credentials_pass(self):
        work = self.project()
        self.credential_files()
        for tool, tool_input in (
            # A single credential file is skipped when the glob or type excludes it.
            ("Grep", {"pattern": "token", "path": "~/.config/claude", "glob": "*.md"}),
            ("Grep", {"pattern": "token", "path": "~/.config/claude", "type": "py"}),
            ("Grep", {"pattern": "x", "path": "~/.config/gh", "glob": "*.toml"}),
            ("Grep", {"pattern": "token", "path": str(work)}),
            # Glob lists names only: a pattern whose fixed part is above the folder.
            ("Glob", {"pattern": "~/.a*/credentials"}),
            # A credential path that does not exist holds nothing to read.
            # (~/.config holds only single credential files here, all excluded by name.)
            ("Grep", {"pattern": "x", "path": "~/.config", "glob": ".pypirc"}),
        ):
            with self.subTest(tool=tool, tool_input=tool_input):
                self.assertIsNone(self.read(tool, cwd=work, **tool_input))

    def test_the_data_volume_firmlink_is_the_same_path(self):
        alias = f"/System/Volumes/Data{self.home}"
        self.assertEqual(self.read("Read", file_path=f"{alias}/.kube/config"), "ask")
        self.assertEqual(
            self.read("Grep", pattern="x", path=f"{alias}/.aws", cwd=self.project()), "ask"
        )

    def test_more_credential_stores_ask(self):
        for path in (
            "~/.vault-token",
            "~/.git-credentials",
            "~/.azure/msal_token_cache.json",
            "~/.config/claude/.credentials.json",
            "~/.claude/.credentials.json",
        ):
            with self.subTest(path=path):
                self.assertEqual(self.read("Read", file_path=path), "ask")

    def test_sudo_asks_wherever_it_leads_a_command(self):
        self.check(
            [
                ("sudo -n true", "ask"),
                ("sudo -v", "ask"),
                ("env A=1 sudo ls", "ask"),
                ("timeout 5 sudo ls", "ask"),
                ("ls && sudo rm x", "ask"),
                ("bash -c 'sudo ls'", "ask"),
                ("/usr/bin/sudo ls", "ask"),
            ]
        )

    def test_naming_sudo_without_running_it_passes(self):
        self.check(
            [
                ("command -v sudo", None),
                ("which sudo", None),
                ("echo sudo", None),
                ("man sudo", None),
                ("rg -n sudo README.md", None),
            ]
        )

    def test_credential_reads_ask(self):
        home = str(self.home)
        for tool, tool_input in (
            ("Read", {"file_path": "~/.aws/credentials"}),
            ("Read", {"file_path": f"{home}/.aws/credentials"}),
            ("Read", {"file_path": f"{home}/.AWS/credentials"}),
            ("Read", {"file_path": "~/.ssh/id_ed25519"}),
            ("Read", {"file_path": "~/.netrc"}),
            ("Grep", {"pattern": "token", "path": "~/.kube"}),
            ("Glob", {"pattern": "~/.config/gcloud/**"}),
            ("Glob", {"pattern": "*", "path": f"{home}/.aws"}),
            ("Read", {"file_path": "~/.docker/config.json"}),
            ("Read", {"file_path": f"{self.home.name}/.npmrc"}),
        ):
            with self.subTest(tool=tool, tool_input=tool_input):
                self.assertEqual(self.read(tool, **tool_input), "ask")

    def test_a_symlink_into_a_credential_folder_asks(self):
        (self.home / ".aws").mkdir()
        (self.home / ".aws" / "credentials").write_text("x")
        link = self.root / "innocent.txt"
        link.symlink_to(self.home / ".aws" / "credentials")
        self.assertEqual(self.read("Read", file_path=str(link)), "ask")

    def test_ordinary_and_allowed_reads_pass(self):
        home = str(self.home)
        work = self.project()
        for tool, tool_input in (
            ("Read", {"file_path": "~/.ssh/config"}),
            ("Read", {"file_path": "~/.ssh/known_hosts"}),
            ("Read", {"file_path": "~/.ssh/id_ed25519.pub"}),
            ("Read", {"file_path": f"{home}/.awsome/notes.md"}),
            ("Read", {"file_path": "README.md"}),
            ("Grep", {"pattern": "aws", "path": "."}),
            ("Grep", {"pattern": "token"}),
            ("Glob", {"pattern": "**/*.py"}),
            ("Glob", {"pattern": "~/.config/**"}),
        ):
            with self.subTest(tool=tool, tool_input=tool_input):
                self.assertIsNone(self.read(tool, cwd=work, **tool_input))

    def test_a_read_without_input_asks(self):
        payload = {"tool_name": "Read", "cwd": str(self.root), "tool_input": "x"}
        self.assertEqual(self.decision(None, payload=payload), "ask")


if __name__ == "__main__":
    unittest.main()
