"""A time-limited cloud permit lets gcloud changes in named non-production projects pass, under a
closed coverage design (hooks/pre_tool_use.py: gcloud_read, gcloud_facts, settle_cloud,
read_permits, permit_write_reason). Permit files only ever live in a temporary state
directory; names are synthetic.
"""

from __future__ import annotations

import importlib.util
import io
import json
import os
import stat
import sys
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from agent_guard_fixture import Fixture, PLUGIN, PYDEPS_HOME, setUpModule, tearDownModule  # noqa: E402,F401
import agent_guard_fixture as fx  # noqa: E402

CREATE = "gcloud compute instances create vm1"
DEV = "dev-sandbox-1"
SEEN = "gcloud create changes cloud or account state"
OK = f"{CREATE} --project {DEV}"
DELETE = f"gcloud compute instances delete vm1 --project {DEV} --quiet"


def iso(delta=timedelta(hours=2)):
    return (datetime.now(timezone.utc) + delta).isoformat()


def load_hook(case):
    """The hook module loaded in this process with the fixture's HOME and XDG paths, so a test
    can spy on its functions. tree-sitter comes from the runner's pydeps directory."""
    tag = f"cp{sys.version_info.major}{sys.version_info.minor}"
    for found in Path(PYDEPS_HOME).glob(f"*-{tag}"):
        if (found / "tree_sitter_bash").is_dir() and str(found) not in sys.path:
            sys.path.insert(0, str(found))
    saved = dict(os.environ)
    os.environ.update(case.env)
    for name in fx.AGENT_VARS:
        os.environ.pop(name, None)
    case.addCleanup(lambda: (os.environ.clear(), os.environ.update(saved)))
    spec = importlib.util.spec_from_file_location("hook_in_process", PLUGIN / "hooks" / "pre_tool_use.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run_in_process(hook, cwd, command):
    decisions = hook.Decisions()
    hook.analyse({"tool_name": "Bash", "cwd": str(cwd), "tool_input": {"command": command}}, decisions)
    return decisions


class Permit(Fixture):
    def setUp(self):
        super().setUp()
        self.permits = self.root / "state" / "agent-hooks" / "agent-guard-permits"
        self.permits.mkdir(parents=True)
        self.permits.chmod(0o700)

    def permit(self, name="dev.json", projects=(DEV,), **extra):
        body = {"tool": "gcloud", "projects": list(projects), "expires": iso(), **extra}
        path = self.permits / name
        path.write_text(json.dumps(body))
        path.chmod(0o600)
        return path

    def log(self):
        path = self.root / "state" / "agent-guard" / "permits.log"
        return path.read_text().splitlines() if path.exists() else []

    def passes(self, command, **kwargs):
        with self.subTest(command=command):
            decision = self.decision(command, **kwargs)
            if decision is not None:
                self.fail(f"{decision}: {self.reason(command)}")

    def asks(self, command, fragment=None, **kwargs):
        with self.subTest(command=command):
            self.assertEqual(self.decision(command, **kwargs), "ask")
            if fragment:
                self.assertIn(fragment, self.reason(command))

    def denies(self, command):
        with self.subTest(command=command):
            self.assertEqual(self.decision(command), "deny")
            self.assertIn("a cloud permit is active", self.reason(command))


class Covered(Permit):
    def test_literal_project_both_spellings(self):
        self.permit()
        self.passes(f"{CREATE} --project {DEV}")
        self.passes(f"{CREATE} --project={DEV}")
        self.passes(f'{CREATE} --project "{DEV}"')
        self.passes(f"gcloud --project {DEV} compute instances create vm1")
        self.passes(f"gcloud --quiet -q --format json --verbosity=error beta compute instances create vm1 --project {DEV}")

    def test_every_table_row_passes_with_literal_words(self):
        self.permit()
        hook = load_hook(self)
        for path, verbs in hook.PERMIT_TABLE.items():
            for verb in verbs.split():
                self.passes(f"gcloud {' '.join(path)} {verb} name1 --project {DEV} --description 'a b'")

    def test_redirects_and_continuations(self):
        self.permit()
        for tail in ("2>&1", ">/dev/null 2>&1", "&> out.log", ">> out.log", "2>out.err", "> out.log 2>&1"):
            self.passes(f"{OK} {tail}")
        self.passes(f"{CREATE} \\\n  --project {DEV} \\\n  --zone us-central1-a")

    def test_positions_in_the_call(self):
        self.permit()
        self.passes(f"{OK} && {OK}")
        self.passes(f"if {OK}; then echo done; fi")
        self.passes(f"for z in a b; do {OK}; done")
        self.passes(f"{{ {OK}; }} | cat")
        self.passes(f"({OK})")
        self.assertEqual(len(self.log()), 6)

    def test_source_earlier_in_the_call_does_not_matter(self):
        self.permit()
        self.passes(f"source env.sh; {OK}")

    def test_the_same_project_in_a_full_resource_name(self):
        self.permit()
        self.passes(f"gcloud compute instances delete projects/{DEV}/zones/z1/instances/vm --project {DEV}")

    def test_audit_line_keeps_path_verb_and_project_only(self):
        self.permit("work.json")
        self.passes(f"{OK} --zone z1 --machine-type m --labels=k=S3cretValue")
        (line,) = self.log()
        self.assertIn("work.json", line)
        self.assertIn(DEV, line)
        self.assertIn("compute instances create", line)
        for left_out in ("--zone", "S3cretValue", "vm1", "--machine-type"):
            self.assertNotIn(left_out, line)

    def test_audit_refuses_a_symlink_hard_link_and_fifo(self):
        self.permit()
        state = self.root / "state" / "agent-guard"
        state.mkdir(parents=True)
        elsewhere = self.root / "elsewhere.log"
        elsewhere.write_text("keep\n")
        link = state / "permits.log"
        link.symlink_to(elsewhere)
        self.passes(OK)
        link.unlink()
        os.link(elsewhere, link)
        self.passes(OK)
        link.unlink()
        os.mkfifo(link)
        self.passes(OK)
        self.assertEqual(elsewhere.read_text(), "keep\n")

    def test_project_id_lengths(self):
        short, long = "abcde1", "a" + "b" * 28 + "c"
        self.assertEqual((len(short), len(long)), (6, 30))
        self.permit(projects=(short, long))
        self.passes(f"{CREATE} --project {short}")
        self.passes(f"{CREATE} --project {long}")


class Literal(Permit):
    """G1: every word read literally, else deny (project problems, run-time words) or ask."""

    SOFT = (
        f"{CREATE} --project \"$P\"",
        f"{CREATE} --project $(printf x)",
        f"{CREATE} --project `printf x`",
        CREATE,
        f"{CREATE} --project {DEV} --project dev-sandbox-2",
        f"{CREATE} --project={DEV} --project {DEV}",
        f"{CREATE} --project",
        f"{OK} --zone \"$Z\"",
        f"{OK} --zone ${{Z:-a}}",
        f"{OK} --labels=a=$B",
        f"{CREATE} --project {DEV} $EXTRA",
        f"{CREATE} --project {DEV} \"$@\"",
        f"{CREATE} --project {DEV} \"${{args[@]}}\"",
    )

    HARD_LITERAL = (
        "gcloud compute instances create vm* --project " + DEV,
        "gcloud compute instances create vm{1,2} --project " + DEV,
        "gcloud compute instances create ~/vm --project " + DEV,
        f"{CREATE} --project {DEV}\\\n-live",
        f"{OK} --description=\"a\\\"b\"",
        f"{OK} --description=a\\ b",
    )

    def test_a_variable_set_once_to_a_literal_counts_as_that_literal(self):
        self.permit()
        self.passes(f'P={DEV}; {CREATE} --project "$P"')
        self.asks(f'P=dev-sandbox-2; {CREATE} --project "$P"')
        self.passes(f'L=blue; {OK} --labels "env=$L"')
        self.asks(f'L=prod; {OK} --labels "env=$L"')
        self.denies(f'P=$(cat project); {CREATE} --project "$P"')

    def test_literal_words_the_lexer_cannot_read_ask_instead_of_denying(self):
        self.permit()
        for command in self.HARD_LITERAL:
            self.asks(command, SEEN)

    def test_quotes_stdin_and_odd_characters_are_literal(self):
        self.permit()
        for tail in (
            "--description 'textPayload=~\"error\\d+\"'",
            "--description 'cost>\"$5\"'",
            "--description='#! /bin/bash\napt-get update'",
            "--description 'a\nb'",
            '--description=" "',
            "--data-file=- <<< 'value'",
            "--data-file=- < secret.txt",
            "--data-file /var/folders/ab/cdef/T/tmp.Xy12/secret.txt",
            "--labels /Users/me/Work/folders/app",
            "--format json > /var/folders/ab/cdef/T/out.json",
        ):
            self.passes(f"{OK} {tail}")
        self.passes(f"gcloud secrets versions add s1 --project {DEV} --data-file=- <<< 'value'")

    def test_denies_with_an_instruction_under_a_live_permit(self):
        self.permit()
        for command in self.SOFT:
            self.denies(command)
        reason = self.reason(CREATE)
        self.assertIn("--project <id>", reason)
        self.assertIn("separate read-only call", reason)
        self.assertIn("--...-file or a pipe", reason)
        self.assertIn(f"covers: {DEV}", reason)

    def test_the_same_shapes_ask_without_a_live_permit(self):
        for command in self.SOFT:
            self.asks(command, SEEN)
        self.permit(expires=iso(timedelta(seconds=-5)))
        for command in self.SOFT[:4]:
            self.asks(command, SEEN)

    def test_run_time_words_in_scope_positions_ask_not_deny(self):
        self.permit()
        for command in (
            f"{OK} --impersonate-service-account=\"$DEPLOY_SA\"",
            f"{OK} --account=\"${{GCP_ACCOUNT}}\"",
            f"{OK} --configuration=$CFG",
            f"{OK} --flags-file=$F",
            f"{OK} --billing-project=$BP",
            f"gcloud logging sinks create s storage.googleapis.com/b --folder=${{FOLDER_ID}} --project {DEV}",
            f"gcloud secrets delete \"projects/$N/secrets/api-key\" --project {DEV}",
            f"gcloud compute instances delete \"https://www.googleapis.com/compute/v1/projects/$P/zones/z/instances/vm\" --project {DEV}",
            f"gcloud compute images create img --source-uri gs://$BUCKET/disk.tar.gz --project {DEV}",
        ):
            self.asks(command)

    def test_what_gcloud_runs_must_be_the_bare_word(self):
        self.permit()
        # No project: only the prefix keeps it from being a deny.
        self.asks(f"A=1 {CREATE}")
        self.asks(f"env {CREATE}")
        for command in (
            f"A=1 {OK}",
            f"env {OK}",
            f"command {OK}",
            f"/usr/bin/{OK}",
            f"./{OK}",
            f"sudo {OK}",
            f"timeout 5 {OK}",
            f"nohup {OK}",
            f"time {OK}",
        ):
            self.asks(command)

    def test_cloudsdk_a_definition_or_an_alias_of_gcloud_and_a_remainder(self):
        self.permit()
        for command in (
            f"export CLOUDSDK_CORE_ACCOUNT=a@example.invalid; {OK}",
            f"env CLOUDSDK_ACTIVE_CONFIG_NAME=other {OK}",
            f"{OK} # cloudsdk_x",
            f"gcloud() {{ command gcloud \"$@\" --account x; }}; {OK}",
            f"function gcloud {{ :; }}; {OK}",
            f"alias gcloud='gcloud --account x'; {OK}",
            f"gcloud compute ssh vm1 --zone z1 --project {DEV} -- ./run",
            f"gcloud compute instances delete vm1 --project {DEV} -- --flag",
        ):
            self.asks(command)

    def test_lexer_shapes(self):
        hook = load_hook(self)
        read = hook.gcloud_read
        self.assertEqual(read("gcloud a 'b c' \"d\"e=f 2>&1"), (["gcloud", "a", "b c", "de=f"], []))
        self.assertEqual(read("gcloud a \\\n b"), (["gcloud", "a", "b"], []))
        self.assertEqual(read("gcloud a >f 2>&1"), (["gcloud", "a"], []))
        self.assertEqual(read("gcloud a &>f"), (["gcloud", "a"], []))
        self.assertEqual(read("gcloud 'a$b\\c\nd' <<< 'x y'"), (["gcloud", "a$b\\c\nd"], []))
        self.assertEqual(read("gcloud a <f"), (["gcloud", "a"], []))
        self.assertEqual(read("gcloud a >f b --x"), (["gcloud", "a"], ["b", "--x"]))
        self.assertEqual(read("gcloud a <<'EOF' --x\nbody $y\nEOF"), (["gcloud", "a"], ["--x"]))
        for end in (";", " ;", "|", "&&", "||", " &", ")", "\n", " # c", " 2>&1 | tail", " > f ; ls"):
            self.assertEqual(read(f"gcloud a{end} --after"), (["gcloud", "a"], []), end)
        for bad in ("gcloud a$b", "gcloud a`b`", "gcloud *", "gcloud {a,b}", "gcloud ~", "gcloud a\\\nb",
                    "gcloud \"a$b\"", "gcloud \"a\\b\"", "gcloud 'a", "gcloud a (b)", "gcloud a\tb\x01",
                    "gcloud a <(b)", "gcloud a <>f", "gcloud a#b", "gcloud a }"):
            with self.subTest(text=bad):
                self.assertIsNone(read(bad))


class Redirects(Permit):
    """F2: the command is read to its real end, whatever the parser hung the redirect on."""

    BEHIND = (("", ""), ("cd /tmp && ", ""), ("echo x | ", ""), ("! ", ""), ("true || ", ""), ("{ ", "; }"),
              ("( ", " )"), ("if ", "; then :; fi"), ("while ", "; do :; done"))

    def test_scope_words_after_a_redirect_ask_behind_every_operator(self):
        self.permit()
        for tail in (
            ">/dev/null --account a@example.invalid",
            "2>&1 --impersonate-service-account sa@x.iam.example.invalid",
            "2>&1 --zone projects/acme-main/zones/z",
            "<<'EOF' --account a@example.invalid\nbody\nEOF",
        ):
            for front, back in self.BEHIND:
                self.asks(f"{front}{DELETE} {tail}{back}")

    def test_a_harmless_word_after_a_redirect_is_denied_with_the_redirect_hint(self):
        self.permit()
        for front, back in self.BEHIND:
            self.denies(f"{front}{DELETE} 2>&1 --zone z1{back}")
            self.denies(f"{front}{DELETE} 2>&1 --project acme-main{back}")
            self.denies(f"{front}{DELETE} 2>/dev/null --zone $Z{back}")
        self.denies(f"{DELETE} <<'EOF' --project acme-main\nbody\nEOF")
        self.denies(f"cd /tmp && {DELETE} <<-EOF --zone z\nbody\nEOF")
        self.denies(f"{OK} <<< y --zone z1")
        self.denies(f"{CREATE} 2>&1 --project {DEV}")
        self.assertIn("put redirects after the last word of the command", self.reason(f"{OK} > /dev/null --zone z1"))

    def test_redirects_at_the_end_of_a_pipeline_or_list_pass(self):
        self.permit()
        self.passes(f"cd /tmp && {OK} 2>&1 | tail -3")
        self.passes(f"{OK} 2>&1 | tee out.log")
        self.passes(f"echo start; {OK} >/dev/null 2>&1; echo done")
        self.passes(f"( {OK} ) 2>&1")
        self.passes(f"{OK} # trailing comment")
        self.passes(f"{OK} &")

    def test_unreadable_commands_still_ask_for_short_options_and_count_projects(self):
        self.permit()
        self.asks(f"{CREATE} --project {DEV} -x \"$Z\"")
        self.asks(f"{CREATE} --project {DEV} -- \"$Z\"")
        self.denies(f"{OK} --project dev-sandbox-2 --description=a\\ b")
        self.denies(f"{CREATE} --project={DEV} --project=dev-sandbox-2 --description=a\\ b")
        self.asks(f"{OK} --description=a\\ b")
        self.asks(f"{CREATE} --project={DEV} --description=a\\ b")

    def test_a_flag_after_the_command_ends_is_not_the_commands(self):
        self.permit()
        self.passes(f"{OK}; ls --long")
        self.passes(f"{OK} && grep --count x f")


class Identity(Permit):
    """F3: another gcloud command of the call with the word auth or config keeps the dialog."""

    def test_in_any_position(self):
        self.permit()
        for first in ("gcloud --quiet config configurations activate other", "gcloud -q auth activate-service-account --key-file k.json",
                      "gcloud --verbosity=error auth login", "gcloud auth login", "gcloud config set account x",
                      "gcloud beta config set project p", "env gcloud auth login", "gcloud compute instances list --format config"):
            self.asks(f"{first}; {OK}")
            self.asks(f"{OK}; {first}")

    def test_a_resource_called_config_server_passes(self):
        self.permit()
        self.passes(f"gcloud compute instances delete config-server --project {DEV}")
        self.passes(f"gcloud compute instances delete authors --project {DEV}")


class Paths(Permit):
    """G2: only the commands of PERMIT_TABLE."""

    def test_not_in_the_table_asks(self):
        self.permit()
        for command in (
            f"gcloud compute firewall-policies rules create 1000 --firewall-policy 123456789012 --action allow --project {DEV}",
            f"gcloud compute firewall-policies delete 123456789012 --project {DEV}",
            f"gcloud compute org-security-policies delete 123456789012 --project {DEV}",
            f"gcloud logging logs delete organizations/123456/logs/x --project {DEV}",
            f"gcloud logging write billingAccounts/0X0X/logs/x hello --project {DEV}",
            f"gcloud network-security security-profiles delete sp --project {DEV}",
            f"gcloud alpha services quota update --service s --metric m --unit u --value 0 --project {DEV}",
            f"gcloud compute shared-vpc enable acme-main --project {DEV}",
            f"gcloud run services delete namespaces/acme-main/services/svc --project {DEV}",
            f"gcloud container clusters create c1 --fleet-project acme-main --project {DEV}",
            f"gcloud run deploy svc --image nginx --platform kubernetes --context c --project {DEV}",
            f"gcloud compute os-login ssh-keys add --key-file k.pub --project {DEV}",
            f"gcloud run deploy svc --image nginx --no-invoker-iam-check --project {DEV}",
            f"gcloud beta run deploy svc --image nginx --public --project {DEV}",
            f"gcloud compute backend-services update bs --global --no-iap --project {DEV}",
            f"gcloud sql instances execute-sql db --project {DEV}",
            f"gcloud compute instances add-metadata vm --metadata k=v --project {DEV}",
            f"gcloud compute instances add-iam-policy-binding vm --project {DEV}",
            f"gcloud run services set-iam-policy svc p.json --project {DEV}",
            f"gcloud compute instances resize vm --project {DEV}",
            f"gcloud compute instances create-with-container vm --project {DEV}",
            f"gcloud --account a@example.invalid compute instances create vm --project {DEV}",
            f"gcloud --trace-token compute iam service-accounts keys create k.json --project {DEV}",
            f"gcloud --flatten x compute instances create vm --project {DEV}",
            f"gcloud storage rm gs://b/x --project {DEV}",
            f"gcloud projects create other-proj --project {DEV}",
            f"gcloud iam roles create r --project {DEV}",
            f"gcloud auth revoke --project {DEV}",
            f"gcloud config set project acme-main",
            f"gcloud pubsub topics delete t --project {DEV}",
            f"gcloud compute instances create vm --project {DEV} --project-id x",
        ):
            self.asks(command)

    def test_no_project_on_an_uncovered_path_asks_instead_of_denying(self):
        self.permit()
        self.asks("gcloud compute org-security-policies delete 123456789012")
        self.asks("gcloud logging logs delete organizations/123456/logs/x")
        self.asks("gcloud storage rm gs://b/x")


class Scope(Permit):
    """G3: flags and values that change scope, identity or endpoint."""

    def test_every_listed_flag_is_accepted_by_the_hook(self):
        self.permit()
        hook = load_hook(self)
        rows = {
            "async": "gcloud sql instances delete db1", "wait": "gcloud run jobs execute j",
        }
        for number, flag in enumerate(sorted(hook.PERMIT_FLAGS - {"project", "quiet"})):
            row = rows.get(flag, "gcloud compute instances create vm1")
            sep = "=" if number % 2 else " "
            self.passes(f"{row} --project {DEV} --{flag}{sep}v")
        self.passes(f"{CREATE} --project {DEV} -q")
        self.passes(f"{CREATE} --project {DEV} --quiet --data-file -")

    def test_unknown_flags_short_options_and_quoted_spellings_ask(self):
        self.permit()
        for tail in ("--unknown v", "--unknown=v", "--no-unknown", "-x", "-m 1", "-z=a", "--Zone z",
                     "--acc'ount' a@example.invalid", "--acc\"ount\"=a@example.invalid", "--Account a"):
            self.asks(f"{OK} {tail}")

    def test_the_dropped_and_excluded_flags_ask(self):
        self.permit()
        for flag in ("--database-flags", "--config-from-file", "--policy-from-file", "--issuance-policy",
                     "--account", "--impersonate-service-account", "--configuration", "--billing-project",
                     "--flags-file", "--access-token-file", "--credential-file-override", "--universe-domain",
                     "--authorization-token-file", "--authority-selector", "--organization", "--folder",
                     "--billing-account", "--host-project", "--member", "--allow-unauthenticated", "--kubeconfig",
                     "--context", "--platform", "--public", "--no-invoker-iam-check", "--cluster-location",
                     "--trace-token", "--fleet-project", "--endpoint-override", "--scopes", "--identity",
                     "--identity-type", "--service-account", "--metadata", "--metadata-from-file", "--image",
                     "--image-project", "--security-group", "--issue-client-certificate", "--enable-dns-access",
                     "--enable-ip-access", "--enable-google-cloud-access", "--no-enable-private-nodes",
                     "--default-url", "--visibility", "--assign-ip", "--ingress", "--security-policy",
                     "--source-ranges", "--clear-server-tls-policy", "--data-api-access", "--ipv6-access-type",
                     "--stack-type", "--ipv6-network-tier", "--root-password"):
            self.asks(f"{OK} {flag} v")
            self.asks(f"{OK} {flag}=v")

    def test_forbidden_values(self):
        self.permit()
        for value in ("projects/acme-main/topics/t", f"projects/{DEV}x/a", f"projects/{DEV}:x", "projects/",
                      "organizations/1", "folders/2", "billingAccounts/3", "namespaces/acme-main/services/s",
                      "https://example.invalid/x", "gs://b/o", "us-docker.pkg.dev/p/r/i", "gcr.io/p/i",
                      "allUsers", "ALLAUTHENTICATEDUSERS", "user:x@example.invalid-allusers"):
            self.asks(f"gcloud compute instances delete {value} --project {DEV}")
            self.asks(f"gcloud compute instances delete vm --labels=k={value} --project {DEV}")

    def test_project_flag_forms(self):
        self.permit()
        self.asks(f"{CREATE} --project dev-other-9", SEEN)
        self.asks(f"{CREATE} --projects {DEV}")
        self.asks(f"{CREATE} --project-id {DEV}")

    def test_project_id_guards(self):
        for project in ("Bad_Project", "abcd", "a" * 31):
            with self.subTest(project=project):
                self.permit(projects=(project,))
                self.asks(f"{CREATE} --project {project}")
        self.permit(projects=(DEV,))
        self.passes(OK)


class Production(Permit):
    CONFIG = '["prod", "production"]'

    def with_values(self, values):
        config = self.root / "config2" / "agent-guard"
        config.mkdir(parents=True, exist_ok=True)
        (config / "prod-targets.toml").write_text(f"values = {values}\n")
        return {"XDG_CONFIG_HOME": str(self.root / "config2")}

    def test_single_token_values(self):
        self.permit(projects=("shop-prod", "prod-shop-1", DEV))
        for project in ("shop-prod", "prod-shop-1"):
            self.asks(f"{CREATE} --project {project}")
        for tail in ("--labels=env=prod", "--description 'a prod b'", "# prod", "; echo production"):
            self.asks(f"{OK} {tail}")
        self.asks(f"{OK}; echo prod")
        self.passes(f"{OK} --labels=env=prodigy")

    def test_multi_token_values_and_globs(self):
        env = self.with_values('["acme-live", "*-prod", "prod-*", "pr*d"]')
        self.permit(projects=("shop-prod", "prod-shop-1", "acme-live", DEV))
        for project in ("shop-prod", "prod-shop-1", "acme-live"):
            self.asks(f"{CREATE} --project {project}", extra_env=env)
        for text in (f"{OK} --labels=team=acme-live", f"{OK} --labels=team=acme-live;", f"echo 'acme-live'; {OK}",
                     f"{OK} # shop-prod.", f"{OK} --labels=a=prod-eu", f"{OK} --labels=a=my-prod-db"):
            self.asks(text, extra_env=env)
        self.passes(f"{OK} --labels=team=acme-lively", extra_env=env)
        self.passes(OK, extra_env=env)

    def test_the_whole_call_text_counts(self):
        self.permit()
        self.asks(f"p() {{ gcloud sql instances patch \"$1\" --project {DEV}; }}; p prod-db; echo done")
        self.asks(f"for i in stg:a prod:b; do echo $i; done; {OK}")


class Outcomes(Permit):
    """G5: pass, deny with an instruction, or ask; nothing is denied without a live permit."""

    def test_no_deny_without_a_live_permit(self):
        for command in (CREATE, f"{CREATE} --project \"$P\"", OK):
            self.asks(command, SEEN)

    def test_other_agents_ask_and_never_pass(self):
        self.permit()
        for env in ({"KURA_AGENT": "pi"}, {"GROK_PLUGIN_ROOT": "/x"}):
            self.asks(OK, extra_env=env)
            self.asks(CREATE, extra_env=env)
        payload = {"tool_name": "Bash", "cwd": str(self.root), "tool_input": {"command": OK}}
        self.assertTrue(self.hook(payload, {"KURA_AGENT": "codex"}).strip())

    def test_mixed_commands(self):
        self.permit(projects=(DEV, "dev-sandbox-2"))
        self.passes(f"{OK} && {CREATE} --project dev-sandbox-2")
        self.denies(f"{OK} && {CREATE}")
        self.asks(f"{OK} && {CREATE} --project dev-other-9")
        self.asks(f"{CREATE} --project dev-other-9; {CREATE}")
        self.asks(f"{OK}; gcloud iam roles create r --project {DEV}")
        self.asks(f"{CREATE}; gcloud iam roles create r --project {DEV}")

    def test_any_other_ask_keeps_the_whole_dialog(self):
        self.permit()
        command = f"{OK}; cat ~/.aws/credentials"
        self.assertEqual(self.decision(command), "ask")
        reason = self.reason(command)
        self.assertIn(SEEN, reason)
        self.assertIn("credentials", reason)
        self.asks(f"{CREATE}; cat ~/.aws/credentials")
        self.asks(f"{OK}; gsutil rm gs://b/x")
        self.asks(f"{OK}; bq query 'DELETE FROM t WHERE true'")

    def test_expiry_and_window(self):
        path = self.permit(expires=iso(timedelta(seconds=-5)))
        self.asks(OK)
        self.asks(CREATE, SEEN)
        path = self.permit(expires=iso(timedelta(hours=30)))
        old = time.time() - 9 * 3600
        os.utime(path, (old, old))
        self.asks(OK)
        young = time.time() - 7 * 3600
        os.utime(path, (young, young))
        self.passes(OK)
        later = time.time() + 600
        os.utime(path, (later, later))
        self.asks(OK)

    def test_unlisted_project_asks(self):
        self.permit()
        self.asks(f"{CREATE} --project dev-other-9", SEEN)


class Review1(Permit):
    def test_public_rules_and_addresses_are_not_covered(self):
        self.permit()
        for command in (
            f"gcloud compute firewall-rules create allow-all --project {DEV} --network default --allow tcp",
            f"gcloud compute firewall-rules update fw1 --project {DEV} --source-ranges 0.0.0.0/0",
            f"gcloud compute firewall-rules delete deny-all-ingress --project {DEV} --quiet",
            f"gcloud compute forwarding-rules create fr1 --project {DEV} --global --target-http-proxy p1 --ports 80",
            f"gcloud sql instances patch db1 --project {DEV} --assign-ip",
            f"gcloud sql instances patch db1 --project {DEV} --assign-ip=true",
        ):
            self.asks(command)
        self.passes(f"gcloud sql instances patch db1 --project {DEV} --no-assign-ip")

    def test_credential_paths_inside_a_value_ask(self):
        self.permit()
        for value in (f"ssh-keys={self.home}/.ssh/id_rsa", f"a,b={self.home}/.aws/credentials",
                      f"k:{self.home}/.config/gcloud/credentials.db"):
            self.asks(f"{CREATE} --project {DEV} --labels {value}")
        self.passes(f"{CREATE} --project {DEV} --labels ssh-keys={self.home}/.ssh/id_ed25519.pub")

    def test_scope_names_count_only_at_the_start_of_a_path(self):
        self.permit()
        for value in ("folders/123", "--parent=folders/123", "organizations/1", "x,namespaces/y"):
            self.asks(f"{OK} --labels {value}")
        self.passes(f"{OK} --labels /var/folders/ab/cdef/T/x")
        self.passes(f"{OK} --labels sub-folders/x")

    def test_the_deny_names_the_covered_projects(self):
        self.permit(projects=(DEV, "dev-sandbox-2"))
        self.assertIn("covers: dev-sandbox-1, dev-sandbox-2", self.reason(CREATE))

    def test_the_audit_line_never_holds_flag_values(self):
        self.permit()
        self.passes(f"gcloud sql instances create db1 --project {DEV} --tier t --labels=pw=S3cretValue")
        self.assertNotIn("S3cretValue", "".join(self.log()))


class Review2(Permit):
    def test_cloud_armor_and_ingress_are_not_covered(self):
        self.permit()
        for command in (
            f"gcloud compute security-policies rules create 1000 --security-policy p --action allow --project {DEV}",
            f"gcloud compute security-policies rules delete 1000 --security-policy p --project {DEV}",
            f"gcloud compute security-policies delete p --project {DEV}",
            f"gcloud compute backend-services update bs --global --security-policy '' --project {DEV}",
            f"gcloud compute backend-services update bs --global --edge-security-policy x --project {DEV}",
            f"gcloud run services update svc --ingress all --region r --project {DEV}",
            f"gcloud run deploy svc --image i --ingress=all --project {DEV}",
        ):
            self.asks(command)
        self.asks(f"gcloud run services update svc --no-ingress --region r --project {DEV}")

    def test_project_is_counted_on_parsed_words(self):
        self.permit()
        for command in (
            f"gcloud compute instances create vm --zone z --description 'gcloud storage ls --project {DEV}' --project {DEV}",
            f"{OK} --description 'use --project flag'",
            f"{OK} --description=--project=x",
        ):
            self.passes(command)
        self.denies(f"{CREATE} \"--project=$P\"")
        self.denies(f"{CREATE} --project=$P --project {DEV}")

    def test_deny_tells_to_fill_in_the_real_project(self):
        self.permit()
        reason = self.reason(CREATE)
        self.assertIn("Fill in the project you actually mean to change", reason)
        self.assertIn("does not list is asked about as before", reason)

    def test_quoted_remainder_and_multi_digit_fd(self):
        self.permit()
        self.asks(f"{OK} '--' x")
        self.asks(f'{OK} "--" x')
        self.asks(f"{OK} 10>f")
        self.passes(f"{OK} 2>f")


class Round3(Permit):
    def test_upper_case_production_values(self):
        self.permit()
        self.asks(f"{OK} --labels=env=PROD")
        self.asks(f"{OK} --labels=env=Production")
        env = {"XDG_CONFIG_HOME": str(self.root / "config3")}
        (self.root / "config3" / "agent-guard").mkdir(parents=True)
        (self.root / "config3" / "agent-guard" / "prod-targets.toml").write_text('values = ["Acme-*"]\n')
        self.asks(f"{OK} --labels=team=ACME-LIVE", extra_env=env)
        self.passes(f"{OK} --labels=team=other", extra_env=env)

    def test_table_rows_without_a_checked_file_are_gone(self):
        self.permit()
        for command in (
            f"gcloud network-security authz-policies delete p1 --location global --project {DEV} --quiet",
            f"gcloud network-security authz-policies import p1 --source p.yaml --project {DEV}",
            f"gcloud compute url-maps import um --source u.yaml --project {DEV}",
            f"gcloud network-security authz-policies delete p1 --project {DEV}",
            f"gcloud compute url-maps import um --project {DEV}",
        ):
            self.asks(command)

    def test_relative_credential_pieces_use_the_tracked_directory(self):
        self.permit()
        self.asks(f"cd {self.home} && {OK} --labels ssh-keys=.ssh/id_rsa")
        self.asks(f"cd {self.home} && {OK} --labels .aws/credentials")
        (self.home / ".ssh").mkdir()
        self.asks(f"cd {self.home}/.ssh && {OK} --labels k=id_rsa")
        self.passes(f"cd {self.root} && {OK} --labels k=notes.txt")
        # An untracked directory: a piece that looks like a path is not trusted, a plain word is.
        self.asks(f'cd "$X" && {OK} --labels k=a/b')
        self.asks(f'cd "$X" && {OK} --labels k=v1.2')
        self.passes(f'cd "$X" && {OK} --labels k=plain')

    def test_a_value_that_is_a_switch_path_asks(self):
        self.permit()
        self.asks(f"{OK} --key-output-file {self.home}/.claude/settings.json")
        self.asks(f"{OK} --cert-output-file={self.permits}/dev.json")

    def test_the_permit_dialog_names_projects_that_match_the_production_list(self):
        for projects, fragment in ((("shop-prod", DEV), "shop-prod match the production list and keep asking"),
                                   (("shop-prod", "prod-eu-1"), "so the permit will cover nothing")):
            with self.subTest(projects=projects):
                content = json.dumps({"tool": "gcloud", "projects": list(projects), "expires": iso()})
                payload = {"tool_name": "Write", "cwd": str(self.root),
                           "tool_input": {"file_path": str(self.permits / "d.json"), "content": content}}
                reason = json.loads(self.hook(payload))["hookSpecificOutput"]["permissionDecisionReason"]
                self.assertIn(fragment, reason)
        content = json.dumps({"tool": "gcloud", "projects": [DEV], "expires": iso()})
        payload["tool_input"]["content"] = content
        reason = json.loads(self.hook(payload))["hookSpecificOutput"]["permissionDecisionReason"]
        self.assertNotIn("production list", reason)


class Round4(Permit):
    def test_removed_rows_and_verbs_ask(self):
        self.permit()
        for command in (
            f"gcloud compute target-https-proxies update web-proxy --url-map admin-um --global --project {DEV} --quiet",
            f"gcloud beta compute target-https-proxies update web-proxy --url-map admin-um --region r1 --project {DEV}",
            f"gcloud dns managed-zones create z1 --dns-name dev.example.invalid. --description d --project {DEV}",
            f"gcloud compute networks peerings create p1 --network n --peer-network m --project {DEV}",
            f"gcloud compute routers nats create n1 --router r1 --region r --project {DEV}",
            f"gcloud compute routers nats delete n1 --router r1 --region r --project {DEV}",
            f"gcloud compute routers nats update n1 --router r1 --region r --project {DEV}",
            f"gcloud sql databases create d1 --instance db1 --project {DEV}",
            f"gcloud sql databases delete d1 --instance db1 --project {DEV}",
            f"gcloud certificate-manager trust-configs create t1 --project {DEV}",
            f"gcloud logging metrics create m1 --description d --project {DEV}",
            f"gcloud monitoring policies create --project {DEV}",
        ):
            self.asks(command)
        self.passes(f"gcloud dns managed-zones delete z1 --project {DEV}")

    def test_the_table_is_pinned_to_the_rows_that_can_be_covered(self):
        table = load_hook(self).PERMIT_TABLE
        self.assertNotIn(("compute", "routers", "nats"), table)
        self.assertNotIn(("sql", "databases"), table)
        self.assertNotIn(("run",), table)
        self.assertNotIn(("dns", "record-sets"), table)
        for key, verb in ((("compute", "networks", "peerings"), "create"),
                          (("compute", "networks", "peerings"), "update"), (("compute", "disks"), "resize"),
                          (("run", "jobs"), "create"), (("certificate-manager", "maps", "entries"), "create"),
                          (("certificate-manager", "trust-configs"), "create"),
                          (("logging", "metrics"), "create"), (("monitoring", "policies"), "create"),
                          (("dns", "managed-zones"), "create"), (("compute", "target-https-proxies"), "update")):
            self.assertNotIn(verb, table[key].split())

    def test_a_target_list_without_values_covers_nothing(self):
        config = self.root / "config4" / "agent-guard"
        config.mkdir(parents=True)
        (config / "prod-targets.toml").write_text('ssh_hosts = ["prod-*"]\n')
        env = {"XDG_CONFIG_HOME": str(self.root / "config4")}
        self.permit(projects=("acme-prod", DEV))
        self.asks(f"gcloud sql instances delete db1 --project acme-prod --quiet", extra_env=env)
        self.asks(OK, extra_env=env)
        content = json.dumps({"tool": "gcloud", "projects": [DEV], "expires": iso()})
        payload = {"tool_name": "Write", "cwd": str(self.root),
                   "tool_input": {"file_path": str(self.permits / "d.json"), "content": content}}
        reason = json.loads(self.hook(payload, env))["hookSpecificOutput"]["permissionDecisionReason"]
        self.assertIn("no production list", reason)
        self.assertIn("will cover nothing", reason)

    def test_a_large_heredoc_is_not_searched(self):
        hook = load_hook(self)
        body = "\n".join(f"line {number} some text and /usr/bin/path{number}:x=y" for number in range(3000))
        command = f"gcloud secrets versions add \"$NAME\" --project {DEV} --data-file=- <<EOF\n{body}\nEOF"
        started = time.monotonic()
        run_in_process(hook, self.root, command)
        self.assertLess(time.monotonic() - started, 1.0)
        self.permit()
        self.denies(command)

    def test_the_timer_fires_again_when_a_library_swallows_the_first_timeout(self):
        hook = load_hook(self)
        hook.TOTAL_SECONDS = 0.3
        hook.TIMER_REPEAT = 0.1
        hook.STARTED = time.monotonic()

        def stand_in(payload, decisions):
            try:
                time.sleep(3)
            except OSError:  # what os.path.realpath does with the first TimeoutError
                pass
            time.sleep(3)

        hook.analyse = stand_in
        stdin = io.TextIOWrapper(io.BytesIO(b"{}"))
        out = io.StringIO()
        started = time.monotonic()
        with mock.patch.object(sys, "stdin", stdin), mock.patch.object(sys, "stdout", out):
            hook.main()
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertIn("ran out of time", out.getvalue())

    def test_the_deny_says_project_is_written_once(self):
        self.permit()
        self.assertIn("--project <id> written exactly once", self.reason(CREATE))
        self.denies(f"gcloud --project {DEV} compute instances delete vm1 --project {DEV} --quiet")

    def test_a_credential_read_through_a_redirect_keeps_the_dialog(self):
        self.permit()
        for command in (
            f"gcloud secrets versions add s1 --project {DEV} --data-file=- < {self.home}/.aws/credentials",
            f"{{ gcloud secrets versions add s1 --project {DEV} --data-file=-; }} < {self.home}/.ssh/id_rsa",
            f"base64 < {self.home}/.ssh/id_rsa | gcloud secrets versions add s1 --project {DEV} --data-file=-",
        ):
            self.asks(command)
        self.passes(f"gcloud secrets versions add s1 --project {DEV} --data-file=- < notes.txt")


class Round5(Permit):
    def test_a_permit_is_not_used_when_the_call_was_not_read_as_the_shell_does(self):
        hook = load_hook(self)
        parser = run_parser(hook)
        reliable = "echo a\n" + OK
        shaky = (
            f"{OK} <<EOF &&\n"
            "echo run-this\n"
            "EOF\n"
            "echo done\n"
            "cat <<EOF\n"
            "EOF"
        )
        self.assertTrue(hook.read_reliably(parser, reliable))
        self.assertFalse(hook.read_reliably(parser, shaky))
        self.permit()
        self.passes(reliable)
        self.asks(shaky, SEEN)

    def test_a_misread_node_keeps_the_dialog(self):
        hook = load_hook(self)
        parser = run_parser(hook)
        # The parser drops the newline after a pipeline of three stages before a line that
        # starts with a backslash and joins two lines into one command.
        shape = f"{OK}\necho a | echo b | echo c\n\\\necho x"
        self.assertFalse(hook.read_reliably(parser, shape))
        self.permit()
        self.asks(shape, SEEN)

    def test_dns_records_and_zone_visibility_are_not_covered(self):
        self.permit()
        for command in (
            f"gcloud dns record-sets update www.dev.example.invalid. --zone z1 --type A --ttl 300 --rrdatas 203.0.113.9 --project {DEV}",
            f"gcloud dns record-sets create sub.dev.example.invalid. --zone z1 --type NS --project {DEV}",
            f"gcloud dns record-sets delete www.dev.example.invalid. --zone z1 --type A --project {DEV}",
            f"gcloud dns managed-zones update z1 --networks n2 --project {DEV}",
            f"gcloud dns managed-zones update z1 --gkeclusters c1 --project {DEV}",
        ):
            self.asks(command)
        self.asks(f"gcloud dns managed-zones update z1 --rrdatas 203.0.113.9 --project {DEV}")
        self.passes(f"gcloud dns managed-zones update z1 --description d --project {DEV}")

    def test_the_verbs_that_can_never_be_covered_are_gone(self):
        self.permit()
        for command in (
            f"gcloud compute disks resize d1 --size 20 --project {DEV}",
            f"gcloud compute networks peerings update p1 --project {DEV}",
            f"gcloud compute snapshots update s1 --project {DEV}",
            f"gcloud run deploy svc --image i --project {DEV}",
            f"gcloud run jobs create j --image i --project {DEV}",
            f"gcloud privateca pools update p1 --project {DEV}",
            f"gcloud privateca certificates revoke --project {DEV}",
            f"gcloud monitoring policies update p1 --project {DEV}",
            f"gcloud certificate-manager maps entries create e1 --map m --project {DEV}",
            f"gcloud compute networks update n1 --project {DEV}",
            f"gcloud compute routers update r1 --project {DEV}",
        ):
            self.asks(command)

    def test_a_permit_file_counts_by_one_rule_for_the_reader_and_the_dialog(self):
        def write(name, content, mtime=None):
            path = self.permits / name
            if isinstance(content, str):
                content = content.encode("utf-8")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
            path.chmod(0o600)
            if mtime:
                os.utime(path, (mtime, mtime))
            return path

        good = json.dumps({"tool": "gcloud", "projects": [DEV], "expires": iso()})
        stale = json.dumps({"tool": "gcloud", "projects": [DEV], "expires": iso(timedelta(seconds=-5))})
        big = json.dumps({"tool": "gcloud", "projects": [DEV], "expires": iso(), "note": "x" * 17000})
        cases = (
            ("dev.txt", good, "does not end in .json"),
            ("dev-permit", good, "does not end in .json"),
            ("dev.JSON", good, "does not end in .json"),
            ("team/dev.json", good, "not directly in the permits directory"),
            ("big.json", big, "larger than 16 KiB"),
            ("old.json", stale, "outside its window"),
            ("bom.json", "\ufeff" + good, "byte order mark"),
        )
        for name, content, fragment in cases:
            with self.subTest(name=name):
                text = content if isinstance(content, str) else content.decode("latin-1")
                payload = {"tool_name": "Write", "cwd": str(self.root),
                           "tool_input": {"file_path": str(self.permits / name), "content": text}}
                reason = json.loads(self.hook(payload))["hookSpecificOutput"]["permissionDecisionReason"]
                self.assertIn("will have no effect", reason)
                self.assertIn(fragment, reason)
                write(name, content)
                self.asks(OK, SEEN)
        # The same bytes in a good place do count, and the dialog says so.
        write("ok.json", good)
        self.passes(OK)

    def test_the_dialog_names_the_projects_however_the_directory_is_spelled(self):
        content = json.dumps({"tool": "gcloud", "projects": [DEV], "expires": iso()})
        for path, cwd in (
            (self.permits.parent / "Agent-Guard-Permits" / "x.json", self.root),
            ("x.json", self.permits),
        ):
            with self.subTest(path=path):
                payload = {"tool_name": "Write", "cwd": str(cwd),
                           "tool_input": {"file_path": str(path), "content": content}}
                reason = json.loads(self.hook(payload))["hookSpecificOutput"]["permissionDecisionReason"]
                self.assertIn(f"gcloud changes in {DEV} pass without asking", reason)

    def test_utf_16_and_other_encodings_are_not_read_as_a_permit(self):
        path = self.permits / "dev.json"
        path.write_bytes(json.dumps({"tool": "gcloud", "projects": [DEV], "expires": iso()}).encode("utf-16"))
        path.chmod(0o600)
        self.asks(OK, SEEN)

    def test_bytes_that_are_not_utf_8_are_not_read_as_a_permit(self):
        path = self.permits / "dev.json"
        body = json.dumps({"tool": "gcloud", "projects": [DEV], "expires": iso(), "note": "ab"}).encode()
        path.write_bytes(body.replace(b"ab", b"a\xffb"))
        path.chmod(0o600)
        self.asks(OK, SEEN)

    def test_more_files_than_the_directory_may_hold_count_for_nothing(self):
        for number in range(4097):
            (self.permits / f"x{number:05}.json").write_bytes(b"{}")
        self.permit("z.json")
        self.asks(OK, SEEN)

    def test_an_edit_of_a_file_that_cannot_count_says_so(self):
        for tool in ("Edit", "MultiEdit"):
            payload = {"tool_name": tool, "cwd": str(self.root), "tool_input": {"file_path": str(self.permits / "dev.txt")}}
            reason = json.loads(self.hook(payload))["hookSpecificOutput"]["permissionDecisionReason"]
            self.assertIn("will have no effect: its name does not end in .json", reason)

    def test_a_byte_order_mark_is_not_read_as_a_permit(self):
        path = self.permits / "dev.json"
        path.write_bytes(b"\xef\xbb\xbf" + json.dumps({"tool": "gcloud", "projects": [DEV], "expires": iso()}).encode())
        path.chmod(0o600)
        self.asks(OK, SEEN)

    def test_a_home_word_is_a_run_time_word_for_the_permit(self):
        self.permit()
        self.denies(f"gcloud secrets versions add s1 --project {DEV} --data-file=\"$HOME/app/secret.txt\"")
        self.denies(f"gcloud secrets versions add s1 --project {DEV} --data-file=${{HOME}}/app/secret.txt")
        self.asks(f"gcloud secrets versions add s1 --project {DEV} --data-file=\"$HOME/.aws/credentials\"")

    def test_a_production_value_in_two_pieces_asks(self):
        self.permit(projects=("shop-prod", DEV))
        self.asks("gcloud compute instances create vm1 --project shop-pr'od'", SEEN)
        self.asks(f"gcloud compute instances create vm-pr\"od\" --project {DEV}", SEEN)
        add = f"gcloud secrets versions add s1 --project {DEV} --data-file=-"
        self.passes(f"printf %s value | {add}")
        for word in ("pr'od'", "pr$'od'", "pr'od'\"$X\"", "pr\\od"):
            self.asks(f"printf %s {word} | {add}", "gcloud add changes")

    def test_a_relative_file_from_an_unknown_directory_asks(self):
        self.permit()
        add = f"gcloud secrets versions add s1 --project {DEV} --data-file"
        pool = "--issuer-pool p1 --issuer-location us-central1"
        csr = f"gcloud privateca certificates create c1 {pool} --project {DEV} --csr"
        for command in (f"{add}=id_rsa", f"{add} id_rsa", f"{add}='~id_rsa'", f"{csr}=id_rsa"):
            for move in ('cd "$X" &&', '[ -d "$X" ] && cd "$X";'):
                self.asks(f"{move} {command}", "changes cloud or account state")
            self.passes(f"cd /tmp && {command}")
        self.passes(f'cd "$X" && {add}=/tmp/value')
        self.passes(f'cd "$X" && {add}=- < /tmp/value')
        self.asks(f'cd "$X" && {add}=- < id_rsa', "changes cloud or account state")
        self.passes(f"cd /tmp && {add}=- < id_rsa")
        self.passes(f'cd "$X" && echo v | {add}=-')

    def test_the_dialog_judges_the_name_the_file_gets(self):
        body = json.dumps({"tool": "gcloud", "projects": [DEV], "expires": iso()})
        written = {"file_path": f"{self.permits}/dev.json/.", "content": body}
        payload = {"tool_name": "Write", "cwd": str(self.root), "tool_input": written}
        reason = json.loads(self.hook(payload))["hookSpecificOutput"]["permissionDecisionReason"]
        self.assertIn(f"gcloud changes in {DEV} pass", reason)


def run_parser(hook):
    import tree_sitter_bash
    from tree_sitter import Language, Parser

    return Parser(Language(tree_sitter_bash.language()))


class Window(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("pre_tool_use_under_test", PLUGIN / "hooks" / "pre_tool_use.py")
        cls.hook = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.hook)

    def test_expiry_boundary(self):
        live = self.hook.permit_live
        self.assertTrue(live(1099.0, 1000.0, 1100.0))
        self.assertFalse(live(1100.0, 1000.0, 1100.0))
        self.assertTrue(live(1000.0, 1000.0, 1100.0))
        self.assertFalse(live(999.0, 1000.0, 1100.0))

    def test_eight_hour_cap_boundary(self):
        live, cap = self.hook.permit_live, 8 * 3600
        self.assertTrue(live(1000.0 + cap - 1, 1000.0, 10**9))
        self.assertFalse(live(1000.0 + cap, 1000.0, 10**9))


class Files(Permit):
    def asks_now(self):
        self.asks(OK, SEEN)

    def test_symlink_and_directory_symlink(self):
        real = self.root / "real.json"
        real.write_text(json.dumps({"tool": "gcloud", "projects": [DEV], "expires": iso()}))
        real.chmod(0o600)
        (self.permits / "dev.json").symlink_to(real)
        self.asks_now()
        (self.permits / "dev.json").unlink()
        self.permit()
        moved = self.root / "moved"
        self.permits.rename(moved)
        self.permits.symlink_to(moved)
        self.asks_now()

    def test_hard_link_fifo_and_modes(self):
        path = self.permit()
        os.link(path, self.root / "second.json")
        self.asks_now()
        (self.root / "second.json").unlink()
        path.chmod(0o660)
        self.asks_now()
        path.chmod(0o602)
        self.asks_now()
        path.chmod(0o600)
        self.passes(OK)
        self.permits.chmod(0o770)
        self.asks_now()

    def test_fifo_does_not_hang(self):
        os.mkfifo(self.permits / "dev.json")
        self.asks_now()

    def test_fifo_with_valid_content_is_not_a_permit(self):
        hook = load_hook(self)
        fifo = self.permits / "dev.json"
        os.mkfifo(fifo, 0o600)
        descriptor = os.open(fifo, os.O_RDWR)
        try:
            os.write(descriptor, json.dumps({"tool": "gcloud", "projects": [DEV], "expires": iso()}).encode())
            self.assertEqual(hook.read_permits(time.time()), ([], []))
        finally:
            os.close(descriptor)

    def test_foreign_owner_is_ignored(self):
        hook = load_hook(self)
        self.permit()
        real = os.fstat

        def fake(kind):
            def fstat(descriptor):
                info = real(descriptor)
                if kind(info.st_mode):
                    values = list(info)
                    values[4] = info.st_uid + 1
                    return os.stat_result(values)
                return info
            return fstat

        self.assertEqual(len(hook.read_permits(time.time())[0]), 1)
        with mock.patch.object(hook.os, "fstat", fake(stat.S_ISREG)):
            found, notes = hook.read_permits(time.time())
            self.assertEqual(found, [])
            self.assertEqual(notes, ["dev.json is not owned by you"])
        with mock.patch.object(hook.os, "fstat", fake(stat.S_ISDIR)):
            self.assertEqual(hook.read_permits(time.time())[0], [])

    def test_oversized_and_bad_content(self):
        self.permit(note="x" * 17000)
        self.asks_now()
        for text in (
            "{not json", "[]", '"gcloud"', "[" * 5000 + "]" * 5000,
            json.dumps({"tool": "gcloud", "projects": [DEV], "expires": iso(), "extra": 1}),
            json.dumps({"tool": "gsutil", "projects": [DEV], "expires": iso()}),
            json.dumps({"tool": "gcloud", "projects": [], "expires": iso()}),
            json.dumps({"tool": "gcloud", "projects": DEV, "expires": iso()}),
            json.dumps({"tool": "gcloud", "projects": [DEV] * 17, "expires": iso()}),
            json.dumps({"tool": "gcloud", "projects": [DEV], "expires": "2999-01-01T00:00:00"}),
            json.dumps({"tool": "gcloud", "projects": [DEV], "expires": 4102444800}),
            json.dumps({"tool": "gcloud", "projects": [DEV], "expires": iso(), "note": 1}),
        ):
            with self.subTest(text=text[:40]):
                path = self.permits / "dev.json"
                path.write_text(text)
                path.chmod(0o600)
                self.asks_now()

    def test_listing_rules(self):
        self.permit("dev.txt")
        self.asks_now()
        (self.permits / "a-bad.json").write_text("{")
        self.permit("b-good.json")
        self.passes(OK)
        # The 32 newest files count, whatever their names: old ones cannot push a new one out.
        old = time.time() - 6 * 3600
        for number in range(32):
            path = self.permit(f"a{number:02}.json", projects=("dev-other-9",))
            os.utime(path, (old + number, old + number))
        os.utime(self.permits / "b-good.json", (old - 100, old - 100))
        self.asks_now()
        (self.permits / "b-good.json").unlink()
        self.permit("z-last.json")
        self.passes(OK)

    def test_directory_is_read_only_for_a_cloud_ask(self):
        self.permit()
        calls = []
        hook = load_hook(self)
        hook.read_permits = lambda now: calls.append(now) or ([], [])
        for command, expected in (("echo hello", 0), ("gcloud compute instances list", 0), ("git status", 0), (OK, 1)):
            with self.subTest(command=command):
                del calls[:]
                run_in_process(hook, self.root, command)
                self.assertEqual(len(calls), expected)

    def test_a_relative_state_directory_is_no_permit(self):
        self.permit()
        output = self.hook({"tool_name": "Bash", "cwd": str(self.root), "tool_input": {"command": OK}}, {"XDG_STATE_HOME": "state"})
        self.assertEqual(json.loads(output)["hookSpecificOutput"]["permissionDecision"], "ask")

    def test_ignored_files_are_named_in_the_ask(self):
        path = self.permit()
        path.chmod(0o660)
        self.assertIn("a permit file was ignored: dev.json is group or world writable", self.reason(OK))
        path.chmod(0o600)
        self.permits.chmod(0o770)
        self.assertIn("permits directory is group or world writable", self.reason(OK))
        self.permits.chmod(0o700)
        os.link(path, self.root / "second.json")
        self.assertIn("dev.json has more than one link", self.reason(OK))
        (self.root / "second.json").unlink()
        self.permit(expires=iso(timedelta(seconds=-5)))
        self.assertNotIn("ignored", self.reason(OK))


class Directory(Permit):
    """G6: the permits directory is a switch."""

    def test_any_mention_asks(self):
        name = "agent-guard-permits"
        for command in (f"ls ~/.local/state/agent-hooks/{name}", f"cat <<'EOF'\n{name}\nEOF", f"echo '{name.upper()}'",
                        f"bash -c 'ls {name}'", f"D={name}; ls $D"):
            with self.subTest(command=command):
                self.assertEqual(self.decision(command), "ask")
                self.assertIn("cloud permit directory", self.reason(command))

    def test_bash_writes_into_the_directory_ask(self):
        for command in (f"echo x > {self.permits}/dev.json", f"touch {self.permits}/dev.json",
                        f"cp p.json {self.permits}/", f"mv {self.root}/state/agent-hooks {self.root}/state/agent-hooks.bak",
                        f"ln -s /elsewhere {self.root}/state/agent-hooks", f"touch {self.root}/state/agent-hooks/x"):
            self.asks(command)

    def test_a_symlinked_ancestor_does_not_hide_the_directory(self):
        real = self.root / "real-state"
        (self.root / "state").rename(real)
        (self.root / "state").symlink_to(real)
        payload = {"tool_name": "Write", "cwd": str(self.root),
                   "tool_input": {"file_path": str(real / "agent-hooks" / "agent-guard-permits" / "dev.json"), "content": "{}"}}
        self.assertEqual(json.loads(self.hook(payload))["hookSpecificOutput"]["permissionDecision"], "ask")
        self.asks(f"touch {real}/agent-hooks/zz")
        self.permit()
        self.passes(OK)
        payload["tool_name"] = "Edit"
        self.assertEqual(json.loads(self.hook(payload))["hookSpecificOutput"]["permissionDecision"], "ask")

    def test_a_link_with_capitals_in_its_name_is_followed(self):
        # Only a file system that tells case apart shows the difference.
        (self.root / "moved").mkdir()
        (self.root / "Linked").symlink_to(self.root / "moved")
        env = {"XDG_STATE_HOME": str(self.root / "Linked")}
        touch = f"touch {self.root}/moved/agent-hooks/x.disabled"
        self.assertEqual(self.decision(touch, extra_env=env), "ask")

    def test_only_paths_inside_the_directory_get_the_permit_dialog(self):
        elsewhere = self.root / "elsewhere" / "agent-guard-permits"
        payload = {"tool_name": "Write", "cwd": str(self.root),
                   "tool_input": {"file_path": str(elsewhere / "dev.json"), "content": "{}"}}
        self.assertEqual(self.hook(payload).strip(), "")
        payload["tool_input"]["file_path"] = str(self.root / "docs" / "agent-guard-permits.md")
        self.assertEqual(self.hook(payload).strip(), "")
        payload["tool_input"]["file_path"] = str(self.permits / "dev.json")
        moved = self.root / "moved"
        self.permits.rename(moved)
        self.permits.symlink_to(moved)
        (self.root / "alias").symlink_to(moved)
        for given in (moved, self.root / "alias"):
            payload["tool_input"]["file_path"] = str(given / "dev.json")
            self.assertEqual(json.loads(self.hook(payload))["hookSpecificOutput"]["permissionDecision"], "ask")

    def reason_for(self, tool, name="dev.json", **tool_input):
        path = self.permits / name
        payload = {"tool_name": tool, "cwd": str(self.root), "tool_input": {"file_path": str(path), **tool_input}}
        data = json.loads(self.hook(payload))["hookSpecificOutput"]
        self.assertEqual(data["permissionDecision"], "ask")
        return data["permissionDecisionReason"]

    def test_write_states_the_grant(self):
        content = json.dumps({"tool": "gcloud", "projects": [DEV, "dev-sandbox-2"], "expires": iso(timedelta(hours=1))})
        reason = self.reason_for("Write", content=content)
        self.assertIn(f"{DEV}, dev-sandbox-2", reason)
        self.assertIn("until ", reason)
        self.assertIn("production projects are never covered", reason)
        self.assertNotIn("hook switch", reason)

    def test_write_end_time_is_capped_at_eight_hours(self):
        content = json.dumps({"tool": "gcloud", "projects": [DEV], "expires": iso(timedelta(days=30))})
        reason = self.reason_for("Write", content=content)
        cap = (datetime.now().astimezone() + timedelta(hours=8)).strftime("%Y-%m-%dT%H:")
        self.assertIn(f"until {cap}", reason)

    def test_write_with_invalid_content(self):
        year_one = json.dumps({"tool": "gcloud", "projects": [DEV], "expires": "0001-01-01T00:00:00+00:00"})
        for content in ("{nope", json.dumps({"tool": "gcloud"}), None, year_one):
            with self.subTest(content=content):
                extra = {} if content is None else {"content": content}
                reason = self.reason_for("Write", **extra)
                self.assertIn("will have no effect", reason)
                if content != year_one:
                    self.assertIn("not a valid cloud permit", reason)
                self.assertIn("production projects are never covered", reason)

    def test_edit_and_multiedit(self):
        for tool in ("Edit", "MultiEdit"):
            with self.subTest(tool=tool):
                reason = self.reason_for(tool)
                self.assertIn("a cloud permit", reason)
                self.assertIn("eight-hour window restarts from the edit", reason)
                self.assertIn("production projects are never covered", reason)

    def test_other_switch_paths_keep_their_reason(self):
        path = self.home / ".claude" / "settings.json"
        output = self.hook({"tool_name": "Write", "cwd": str(self.root), "tool_input": {"file_path": str(path), "content": "{}"}})
        self.assertIn("a Claude setting or hook switch the user controls",
                      json.loads(output)["hookSpecificOutput"]["permissionDecisionReason"])


if __name__ == "__main__":
    unittest.main()
