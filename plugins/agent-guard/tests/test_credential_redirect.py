"""The target of an input redirect that names a credential path asks, as a word naming it does
(hooks/pre_tool_use.py: Shell.redirect_reads, credential_path)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from agent_guard_fixture import Fixture, setUpModule, tearDownModule  # noqa: E402,F401


class Redirect(Fixture):
    def ask_reason(self, command, cwd=None):
        with self.subTest(command=command):
            self.assertEqual(self.decision(command, cwd=cwd), "ask")
            self.assertIn("credential path", self.reason(command, cwd))

    def test_input_redirects_naming_credential_paths_ask(self):
        home = self.home
        (home / ".ssh").mkdir()
        for command in (
            f"cat < {home}/.aws/credentials",
            f"cat 0< {home}/.aws/credentials",
            f"cat < '{home}/.ssh/id_rsa'",
            f"cat <{home}/.netrc",
            f"base64 < {home}/.ssh/id_rsa | wc -c",
            f"{{ cat; }} < {home}/.ssh/id_rsa",
            f"( cat ) < {home}/.ssh/id_rsa",
            f"for i in 1; do cat; done < {home}/.ssh/id_rsa",
            f"while read -r l; do echo; done < {home}/.aws/credentials",
            f"< {home}/.netrc",
            f"exec 3< {home}/.netrc",
            f"exec < {home}/.ssh/id_rsa",
            f"cat < {home}/.config/gcloud/credentials.db",
            f"bash -c 'cat < {home}/.aws/credentials'",
            f"cat < {home}/.ssh/../.aws/credentials",
            f"K={home}/.ssh/deploy_key; cat < \"$K\"",
            f"cd {home} && cat < .ssh/id_rsa",
            "cat < ~/.aws/credentials",
        ):
            self.ask_reason(command)

    def test_a_redirect_hung_on_any_node_asks(self):
        netrc = f"{self.home}/.netrc"
        for template in (
            "K=$(< F); printf %s \"$K\" | wc",
            "printf %s \"$(< F)\" | wc",
            "cat <<EOF\n$(< F)\nEOF",
            "f() { cat; } < F; f | wc",
            "function f { cat; } < F; f",
            "x=`< F`",
            "cat <(cat < F)",
            "cat <(< F)",
            "[[ $(< F) ]]",
            "[[ -n $(< F) ]]",
            "for x in $(< F); do :; done",
            "echo ${v:-$(< F)}",
            "echo $(( $(< F) + 1 ))",
            "a=($(< F))",
            "export K=$(< F)",
            "echo hi > $(< F)",
            "{ { cat; } < F; }",
            "case x in x) :;; esac < F",
            "select i in 1; do :; done < F",
            "until cat < F; do :; done",
            "! cat < F",
            "time { cat; } < F",
        ):
            self.ask_reason(template.replace("F", netrc))
        for command in (f"f() {{ :; }} > {self.home}/.claude/settings.json",
                        f"x=$(echo hi > {self.home}/.claude/settings.json)",
                        f"echo ${{v:-$(echo hi > {self.home}/.claude/settings.json)}}"):
            with self.subTest(command=command):
                self.assertEqual(self.decision(command), "ask")

    def test_a_remote_script_names_paths_on_the_host(self):
        for command in (
            "ssh prod-1 'while read -r l; do echo \"$l\"; done < ~/.ssh/authorized_keys'",
            "ssh prod-1 'cd /srv && wc -l < ~/.ssh/authorized_keys'",
            "ssh prod-1 'x=$(< ~/.ssh/authorized_keys); echo \"$x\"'",
        ):
            with self.subTest(command=command):
                self.assertIsNone(self.decision(command))

    def test_a_single_redirect_gives_one_reason(self):
        netrc = f"{self.home}/.netrc"
        for command in (f"cat < {netrc}", f"x=$(< {netrc})", f"{{ cat; }} < {netrc}",
                        f"cat <<EOF < {netrc}\nx\nEOF",
                        f"{{ cat; }} <<EOF < {netrc}\nx\nEOF", f"{{ cat; }} 3< {netrc} <<EOF\nx\nEOF"):
            reason = self.reason(command)
            self.assertEqual(reason.count("credential path"), 1, reason)

    def test_exceptions_other_redirects_and_plain_files_pass(self):
        home = self.home
        (home / ".ssh").mkdir()
        for command in (
            f"cat < {home}/.ssh/config",
            f"cat < {home}/.ssh/known_hosts",
            f"cat < {home}/notes.txt",
            "cat < notes.txt",
            f"echo hi > {home}/out.txt",
            f"cat <<< {home}/.aws/credentials",
            f"cat <<EOF\n{home}/.aws/credentials\nEOF",
        ):
            with self.subTest(command=command):
                self.assertIsNone(self.decision(command))


if __name__ == "__main__":
    unittest.main()
