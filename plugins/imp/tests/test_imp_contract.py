"""Fixtures for hooks/imp_contract.py, run by `mise run test`.

mise is a stub (IMP_CONTRACT_MISE) that answers from a JSON spec and logs each call, so the
hook's own logic is tested without the network or charliie-dev/meta; the real atoms are
covered by meta's .github/tests/imp/test_receipt.py. Moved from charliie-dev/dot.nix
tests/lib/imp_contract_hook.py; the hook now runs the way hooks/hooks.json starts it, through
hooks/_kura_run.py.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

HOOKS = Path(__file__).resolve().parents[1] / "hooks"
HOOK = HOOKS / "imp_contract.py"
RUNNER = HOOKS / "_kura_run.py"

STUB = r"""#!/usr/bin/env python3
import json, os, sys, time
spec = json.load(open(os.environ["STUB_SPEC"]))
task = sys.argv[3]
with open(os.environ["STUB_LOG"], "a") as f:
    f.write(json.dumps({"cwd": os.getcwd(), "argv": sys.argv[1:]}) + "\n")
ans = spec.get(task, {"exit": 9, "stderr": "no such task"})
time.sleep(ans.get("sleep_in", {}).get(os.getcwd(), ans.get("sleep", 0)))
sys.stdout.write(ans.get("stdout", ""))
sys.stderr.write(ans.get("stderr", ""))
sys.exit(ans.get("exit", 0))
"""

C1 = {
    "id": "c1",
    "title": "Guard asks",
    "tests": ["t one"],
    "path": "docs/contract/c1.md",
}
C0 = {"id": "c0", "title": "Style holds", "tests": [], "path": "docs/contract/c0.md"}


def missing(*ids):
    return {
        "exit": 1 if ids else 0,
        "stdout": json.dumps(
            {
                "missing": [
                    {
                        "id": i,
                        "title": "",
                        "reason": "no receipt",
                        "command": f"mise run imp:run {i}",
                    }
                    for i in ids
                ]
            }
        ),
    }


class HookTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(os.path.realpath(tmp.name))
        self.repo = self.tmp / "repo"
        (self.repo / ".git").mkdir(parents=True)
        (self.repo / "docs" / "contract").mkdir(parents=True)
        (self.repo / "src").mkdir()
        (self.repo / ".imp.toml").write_text("approvals = 0\n")
        (self.repo / "docs" / "contract" / "c1.md").write_text(
            "---\nid: c1\ncovers: [src/**]\n---\n"
        )
        self.state = self.tmp / "state"
        self.spec_path, self.log = self.tmp / "spec.json", self.tmp / "calls.jsonl"
        stub = self.tmp / "mise"
        stub.write_text(STUB)
        stub.chmod(0o755)
        self.env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": os.environ.get("HOME", ""),
            "IMP_CONTRACT_MISE": str(stub),
            "IMP_CONTRACT_STATE_DIR": str(self.state),
            # The contract-review nudge has its own test; elsewhere it would add text.
            "IMP_REVIEW_NUDGE_DISABLE": "1",
            "STUB_SPEC": str(self.spec_path),
            "STUB_LOG": str(self.log),
        }
        self.spec(
            {
                "imp:covers": {"stdout": json.dumps([C1])},
                "imp:check": {},
                "imp:verify": missing(),
            }
        )

    def spec(self, data):
        self.spec_path.write_text(json.dumps(data))

    def hook(self, mode, payload, env=None, timeout=20):
        r = subprocess.run(
            [sys.executable, "-IS", str(RUNNER), "--gate", "advisory", HOOK.name, mode],
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            env={**self.env, **(env or {})},
            timeout=timeout,
            check=False,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout) if r.stdout.strip() else None

    def edit(self, mode, path, session="s1", tool="Edit", cwd=None, env=None):
        return self.hook(
            mode,
            {
                "session_id": session,
                "tool_name": tool,
                "tool_input": {"file_path": str(path)},
                "cwd": str(cwd or self.repo),
            },
            env,
        )

    def stop(self, session="s1", env=None):
        return self.hook(
            "stop", {"session_id": session, "hook_event_name": "Stop"}, env
        )

    def calls(self):
        if not self.log.exists():
            return []
        return [json.loads(x)["argv"][2] for x in self.log.read_text().splitlines()]

    def audit(self):
        p = self.state / "imp-contract.jsonl"
        return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []

    def edit_both(self, path, session="s1"):
        first = self.edit("preflight", path, session)
        self.edit("pending", path, session)
        return first

    # ---- known-good ------------------------------------------------------------------------

    def test_outside_imp_repos_nothing_runs(self):
        other = self.tmp / "plain"
        (other / ".git").mkdir(parents=True)
        self.assertIsNone(self.edit("preflight", other / "x.py"))
        self.assertIsNone(self.edit("pending", other / "x.py"))
        self.assertEqual(self.calls(), [])

    def test_repo_without_covers_skips_mise(self):
        (self.repo / "docs" / "contract" / "c1.md").write_text(
            "---\nid: c1\ntests: []\n---\n"
        )
        self.assertIsNone(self.edit_both(self.repo / "src" / "a.py"))
        self.assertEqual(self.calls(), [])
        self.assertIsNone(self.stop())

    def test_uncovered_file_and_other_tools_pass(self):
        self.spec({"imp:covers": {"stdout": "[]"}})
        self.assertIsNone(self.edit_both(self.repo / "README"))
        self.assertIsNone(
            self.edit("preflight", self.repo / "src" / "a.py", tool="Read")
        )
        self.assertIsNone(self.stop())
        self.assertEqual(self.calls(), ["imp:covers"])

    def test_valid_receipts_let_stop_pass_and_clear_pending(self):
        self.edit_both(self.repo / "src" / "a.py")
        self.assertIsNone(self.stop())
        self.assertEqual(self.calls(), ["imp:covers", "imp:verify"])
        self.assertIsNone(self.stop())  # pending cleared: no second verify
        self.assertEqual(self.calls().count("imp:verify"), 1)

    # ---- known-bad -------------------------------------------------------------------------

    def test_reminds_once_per_contract_per_session(self):
        out = self.edit("preflight", self.repo / "src" / "a.py")
        ctx = out["hookSpecificOutput"]["additionalContext"]
        self.assertEqual(out["hookSpecificOutput"]["hookEventName"], "PreToolUse")
        self.assertIn("`c1`", ctx)
        self.assertIn("mise run imp:run c1", ctx)
        self.assertIsNone(self.edit("preflight", self.repo / "src" / "b.py"))
        self.assertIsNotNone(
            self.edit("preflight", self.repo / "src" / "b.py", session="s2")
        )

    def test_missing_receipt_blocks_stop_with_the_command(self):
        self.spec(
            {
                "imp:covers": {"stdout": json.dumps([C1, C0])},
                "imp:verify": missing("c1"),
            }
        )
        self.edit_both(self.repo / "src" / "a.py")
        out = self.stop()
        self.assertEqual(out["decision"], "block")
        self.assertIn("mise run imp:run c1", out["reason"])
        verify = json.loads(self.log.read_text().splitlines()[-1])
        self.assertEqual(verify["argv"][3:], ["c1"])  # c0 has no tests: never asked for
        self.assertEqual(verify["cwd"], str(self.repo))

    def many(self, count, first="x" * 90):
        many = [{**C1, "id": f"number-{i}", "title": "x" * 90} for i in range(count)]
        many[0]["title"] = first
        ids = [c["id"] for c in many]
        self.spec(
            {
                "imp:covers": {"stdout": json.dumps(many)},
                "imp:check": {},
                "imp:verify": missing(*ids),
            }
        )
        return ids

    def named(self, text, ids):
        self.assertLess(len(text), 10000)
        self.assertNotIn("…", text)
        words = text.replace("`", " ").split()
        return [i for i in ids if i in words]

    def preflight(self, path):
        out = self.edit("preflight", path)
        return out["hookSpecificOutput"]["additionalContext"] if out else ""

    def test_a_long_list_names_every_contract(self):
        # One title that does not fit must not take the full line of the others.
        ids = self.many(80, first="y" * 6000)
        source = self.repo / "src" / "a.py"
        context = self.preflight(source)
        self.assertEqual(self.named(context, ids), ids)
        self.assertIn("`number-1`（docs/contract/c1.md）", context)
        self.assertIn(f"repo：{self.repo}", context)
        self.edit("pending", source)
        reason = self.stop()["reason"]
        self.assertEqual(self.named(reason, ids), ids)
        self.assertIn(str(self.repo), reason)
        self.assertIn("跑到全過再結束", reason)
        self.assertEqual(self.preflight(source), "")

    def test_contracts_that_do_not_fit_come_with_the_next_edit(self):
        ids = self.many(1500)
        source = self.repo / "src" / "a.py"
        seen = []
        for _ in range(5):
            seen += self.named(self.preflight(source), ids)
        self.assertEqual(sorted(seen), sorted(ids))
        self.edit("pending", source)
        reason = self.stop()["reason"]
        self.named(reason, ids)
        self.assertIn("份放不下", reason)
        self.assertIn("跑到全過再結束", reason)

    def test_repositories_with_long_paths_never_lose_an_id(self):
        ids = self.many(3)
        root = self.repo
        for depth in range(4):
            root = root.joinpath(*[f"{depth}{'d' * 180}"] * 1)
            (root / "docs" / "contract").mkdir(parents=True)
            (root / ".imp.toml").write_text("approvals = 0\n")
            (root / "docs" / "contract" / "c1.md").write_text(
                "---\nid: c1\ncovers: [src/**]\n---\n"
            )
        source = root / "a.py"
        seen = 0
        for _ in range(6):
            context = self.preflight(source)
            self.named(context, ids)
            seen += context.count("`number-2`")
        self.assertEqual(seen, 5)

    def test_two_repositories_share_the_message(self):
        inner = self.repo / "inner"
        (inner / "docs" / "contract").mkdir(parents=True)
        (inner / ".imp.toml").write_text("approvals = 0\n")
        (inner / "docs" / "contract" / "c1.md").write_text(
            "---\nid: c1\ncovers: [src/**]\n---\n"
        )
        (inner / "src").mkdir()
        ids = self.many(80)
        source = inner / "src" / "a.py"
        context = self.preflight(source)
        self.assertEqual(self.named(context, ids), ids)
        self.edit("pending", source)
        reason = self.stop()["reason"]
        for text in (context, reason):
            sections = text.split(str(self.repo))
            self.assertIn(str(inner), text)
            self.assertGreater(len(sections), 2)
            self.assertEqual(text.count("number-79"), 2)

    # ---- covers that name functions: the hook passes the changed lines -------------------

    def named_covers(self):
        (self.repo / "docs" / "contract" / "c1.md").write_text(
            "---\nid: c1\ncovers:\n  - src/a.rs::load\n---\n"
        )
        src = self.repo / "src" / "a.rs"
        src.write_text("".join(f"line {n}\n" for n in range(1, 11)))
        return src

    def tool(self, tool, path, **ti):
        return self.hook(
            "preflight",
            {
                "session_id": "s1",
                "tool_name": tool,
                "tool_input": {"file_path": str(path), **ti},
                "cwd": str(self.repo),
            },
        )

    def covers_args(self):
        calls = [json.loads(x)["argv"][2:] for x in self.log.read_text().splitlines()]
        return [c[1:-1] for c in calls if c[0] == "imp:covers"]

    def test_changed_lines_go_to_covers(self):
        src = self.named_covers()
        text = src.read_text()
        edit = lambda old, new, **kw: {"old_string": old, "new_string": new, **kw}
        cases = [
            # Context lines around the change are not part of it.
            ("Edit", edit("line 3\nline 4\nline 5", "line 3\nX\nline 5"), "4-4"),
            ("Edit", edit("line 6\n", ""), "5-7"),
            ("Edit", edit("line 7\n", "line 7\nnew\n"), "7-8"),  # between two lines
            ("Edit", edit("line", "row", replace_all=True), "1-10"),
            (
                "MultiEdit",
                {"edits": [edit("line 2", "X"), edit("line 9", "Y")]},
                "2-2,9-9",
            ),
            ("Write", {"content": text.replace("line 8", "X")}, "8-8"),
            ("Write", {"content": "new\n" + text}, "1-1"),
            # A blank line that becomes code can belong to what stands below it.
            ("Write", {"content": text.replace("line 5\n", "line 5\nx\n")}, "5-6"),
        ]
        for tool, ti, want in cases:
            with self.subTest(want):
                self.log.unlink(missing_ok=True)
                self.tool(tool, src, **ti)
                self.assertEqual(self.covers_args(), [["--lines", want]])

    def test_a_blank_line_that_changes_reaches_its_neighbours(self):
        src = self.named_covers()
        src.write_text("use x;\n\nfn load() {}\n")
        self.tool("Edit", src, old_string="use x;\n\n", new_string="use x;\n#[a]\n")
        self.assertEqual(self.covers_args(), [["--lines", "1-3"]])
        # The same, in one block with a change of the code above it.
        for old in ("fn a() { x(); }\n\n", "fn a() { x(); }\n"):
            self.log.unlink()
            src.write_text(old + "fn load() {}\n")
            self.tool("Edit", src, old_string=old, new_string="fn a() { y(); }\n#[b]\n")
            want = f"1-{old.count(chr(10)) + 1}"
            self.assertEqual(self.covers_args(), [["--lines", want]])
        # Code added below the last line of a function, after a blank line.
        self.log.unlink()
        src.write_text("def load():\n    a = 1\n\n\ndef other():\n    pass\n")
        self.tool("Edit", src, old_string="a = 1\n", new_string="a = 1\n\n    b = 2\n")
        self.assertEqual(self.covers_args(), [["--lines", "2-5"]])

    def test_edits_without_known_lines_ask_for_the_whole_file(self):
        src = self.named_covers()
        for tool, ti in (
            ("Edit", {"old_string": "absent", "new_string": "x"}),
            ("Edit", {}),
            ("Write", {"content": src.read_text()}),  # changes nothing
            ("NotebookEdit", {"new_source": "x"}),
        ):
            with self.subTest(f"{tool} {sorted(ti)}"):
                self.log.unlink(missing_ok=True)
                self.tool(tool, src, **ti)
                self.assertEqual(self.covers_args(), [[]])
        self.log.unlink()
        self.tool("Write", self.repo / "src" / "new.rs", content="x\n")
        self.assertEqual(self.covers_args(), [[]])

    def test_the_lines_of_the_new_file_are_asked_after_the_edit(self):
        src = self.named_covers()
        load = "def load():\n    a = 1\n\n"
        c2 = {**C1, "id": "c2"}
        for n, (old, new, before, after) in enumerate((
            # Each edit moves code into `load`, which only the new file shows.
            ("x = 1\n", "    x = 1\n", "4-4", "4-4"),
            ("def other():\n    b = 2\n", "# def other():\n    b = 2\n", "4-4", "4-4"),
            ("# note\nx = 1\n", "# note\n    x = 1\n    y = 2\n", "4-6", "4-7"),
        )):
            with self.subTest(old=old, new=new):
                self.log.unlink(missing_ok=True)
                src.write_text(load + old)
                payload = {
                    "session_id": f"n{n}",
                    "tool_name": "Edit",
                    "tool_use_id": "t",
                    "tool_input": {"file_path": str(src), "old_string": old, "new_string": new},
                    "cwd": str(self.repo),
                }
                self.spec({"imp:covers": {"stdout": "[]"}})
                self.hook("preflight", payload)
                src.write_text(load + new)
                self.spec({"imp:covers": {"stdout": json.dumps([c2])}, "imp:verify": missing("c2")})
                self.hook("pending", payload)
                self.assertEqual(self.covers_args(), [["--lines", before], ["--lines", after]])
                self.assertIn("`c2`", self.stop(f"n{n}")["reason"])

    def edit_then_ask(self, session, path, on_disk, after):
        """One edit of `path`; `after` is what the stub answers once the file is written."""
        payload = {
            "session_id": session,
            "tool_name": "Edit",
            "tool_use_id": "t",
            "tool_input": {"file_path": str(path), "old_string": "line 3", "new_string": "X"},
            "cwd": str(self.repo),
        }
        self.log.unlink(missing_ok=True)
        self.spec({"imp:covers": {"stdout": json.dumps([C1])}})
        self.hook("preflight", payload)
        path.write_text(on_disk)
        self.spec({"imp:covers": after, "imp:verify": missing("c1")})
        return self.hook("pending", payload)

    def test_a_contract_found_after_the_edit_is_named_once(self):
        src = self.named_covers()
        done = src.read_text().replace("line 3", "X")
        c2 = {**C1, "id": "c2", "tests": []}  # no receipt will ask for it
        both = {"stdout": json.dumps([C1, c2])}
        text = self.edit_then_ask("s1", src, done, both)["hookSpecificOutput"]["additionalContext"]
        self.assertIn("`c2`", text)
        self.assertNotIn("`c1`", text)  # named before the edit
        src.write_text(done.replace("X", "line 3"))
        self.assertIsNone(self.edit_then_ask("s1", src, done, both))

    def nested_repo(self):
        """A second repository in the first; returns a source file of both."""
        self.named_covers()
        inner = self.repo / "inner"
        (inner / "docs" / "contract").mkdir(parents=True)
        (inner / ".imp.toml").write_text("approvals = 0\n")
        (inner / "docs" / "contract" / "c1.md").write_text(
            "---\nid: c1\ncovers: [src/a.rs::load]\n---\n"
        )
        (inner / "src").mkdir()
        src = inner / "src" / "a.rs"
        src.write_text("line 1\nline 3\n")
        return src

    def test_a_slow_repository_does_not_take_the_time_of_the_hook(self):
        src = self.nested_repo()
        for slow, quick in ((src.parents[1], self.repo), (self.repo, src.parents[1])):
            with self.subTest(slow=slow):
                self.spec({"imp:covers": {"stdout": json.dumps([C1]), "sleep_in": {str(slow): 60}}})
                payload = {
                    "session_id": f"s-{slow.name}",
                    "tool_name": "Edit",
                    "tool_input": {"file_path": str(src), "old_string": "line 3", "new_string": "X"},
                    "cwd": str(self.repo),
                }
                # The slow one uses 1 s with --lines and 2 s without; both stay in the budget.
                env = {"IMP_CONTRACT_TIMEOUT": "2", "IMP_CONTRACT_BUDGET": "6"}
                out = self.hook("preflight", payload, env=env)
                text = out["hookSpecificOutput"]["additionalContext"]
                self.assertIn(f"repo：{quick}\n", text)
                self.assertNotIn(f"repo：{slow}\n", text)
        # The budget is the limit, not the number of repositories times the timeout.
        self.spec({"imp:covers": {"stdout": "[]", "sleep": 60}})
        start = time.monotonic()
        self.hook("preflight", payload, env={"IMP_CONTRACT_BUDGET": "2"})
        self.assertLess(time.monotonic() - start, 6)

    def edit_of(self, session, path):
        return {
            "session_id": session,
            "tool_name": "Edit",
            "tool_use_id": "t",
            "tool_input": {"file_path": str(path), "old_string": "line 3", "new_string": "X"},
            "cwd": str(self.repo),
        }

    def test_a_hook_killed_after_the_edit_keeps_what_was_found_before(self):
        src = self.named_covers()
        payload = self.edit_of("s1", src)
        self.spec({"imp:covers": {"stdout": json.dumps([C1])}})
        self.hook("preflight", payload)
        src.write_text(src.read_text().replace("line 3", "X"))
        self.spec({"imp:covers": {"stdout": "[]", "sleep": 8}, "imp:verify": missing("c1")})
        with self.assertRaises(subprocess.TimeoutExpired):
            self.hook("pending", payload, timeout=3)
        self.assertIn("`c1`", self.stop("s1")["reason"])

    def test_a_slow_repository_after_the_edit_does_not_stop_the_others(self):
        src = self.nested_repo()
        inner = src.parents[1]
        for slow, quick in ((inner, self.repo), (self.repo, inner)):
            with self.subTest(slow=slow):
                payload = self.edit_of(f"s-{slow.name}", src)
                slowly = {"stdout": json.dumps([C1]), "sleep_in": {str(slow): 60}}
                self.spec({"imp:covers": slowly, "imp:verify": missing("c1")})
                env = {"IMP_CONTRACT_TIMEOUT": "2", "IMP_CONTRACT_BUDGET": "4"}
                self.hook("preflight", payload, env=env)  # no cache for the slow one
                self.hook("pending", payload, env=env)
                self.assertIn(str(quick), self.stop(f"s-{slow.name}")["reason"])

    def test_a_contract_that_was_too_slow_before_the_edit_is_named_after_it(self):
        src = self.named_covers()
        payload = self.edit_of("s1", src)
        c2 = {**C1, "id": "c2", "tests": []}
        self.spec({"imp:covers": {"stdout": "[]", "sleep": 60}})
        self.assertIsNone(self.hook("preflight", payload, env={"IMP_CONTRACT_BUDGET": "1"}))
        self.spec({"imp:covers": {"stdout": json.dumps([c2])}})
        out = self.hook("pending", payload)
        self.assertIn("`c2`", out["hookSpecificOutput"]["additionalContext"])

    def test_a_slow_repository_leaves_time_for_the_others(self):
        src = self.nested_repo()
        inner = src.parents[1]
        # The timeout of one lookup is as long as the whole budget, as in the defaults.
        env = {"IMP_CONTRACT_TIMEOUT": "4", "IMP_CONTRACT_BUDGET": "4"}
        slowly = {"stdout": json.dumps([C1]), "sleep_in": {str(inner): 60}}
        self.spec({"imp:covers": slowly})
        out = self.hook("preflight", self.edit_of("s1", src), env=env)
        self.assertIn(f"repo：{self.repo}\n", out["hookSpecificOutput"]["additionalContext"])

    def test_a_repository_that_is_not_asked_takes_no_time(self):
        src = self.nested_repo()
        inner = src.parents[1]
        for contract in (self.repo / "docs" / "contract").glob("*.md"):
            contract.write_text("---\nid: c1\n---\n")  # no covers
        self.spec({"imp:covers": {"stdout": json.dumps([C1]), "sleep_in": {str(inner): 2.5}}})
        env = {"IMP_CONTRACT_TIMEOUT": "8", "IMP_CONTRACT_BUDGET": "8"}
        out = self.hook("preflight", self.edit_of("s1", src), env=env)
        self.assertIn(f"repo：{inner}\n", out["hookSpecificOutput"]["additionalContext"])

    def test_bad_output_of_one_repository_does_not_hide_the_others(self):
        src = self.nested_repo()
        inner = src.parents[1]
        stub = Path(self.env["IMP_CONTRACT_MISE"])
        for bad in ("no json", "null"):
            with self.subTest(bad):
                stub.write_text(
                    STUB.replace(
                        "ans = spec",
                        f"if os.getcwd() == {str(inner)!r}: print({bad!r}); sys.exit(0)\nans = spec",
                    )
                )
                self.spec({"imp:covers": {"stdout": json.dumps([C1])}})
                out = self.hook("preflight", self.edit_of(f"s-{bad[:2]}", src))
                self.assertIn("`c1`", out["hookSpecificOutput"]["additionalContext"])

    def test_a_failed_check_still_names_the_contract(self):
        self.named_covers()
        contract = self.repo / "docs" / "contract" / "c1.md"
        contract.write_text(contract.read_text() + "line 3\n")
        c2 = {**C1, "id": "c2", "tests": [], "title": "a\u202eb"}
        self.spec(
            {
                "imp:covers": {"stdout": json.dumps([c2])},
                "imp:check": {"exit": 1, "stderr": "bad front matter"},
            }
        )
        out = self.hook("pending", self.edit_of("s1", contract))
        self.assertIn("bad front matter", out["reason"])
        self.assertIn("`c2`", out["reason"])
        self.assertNotIn("\u202e", out["reason"])

    def test_a_large_rewrite_does_not_take_the_time_of_the_hook(self):
        src = self.named_covers()
        src.write_text("a\n" * 1990)
        self.spec({"imp:covers": {"stdout": json.dumps([C1])}})
        start = time.monotonic()
        out = self.tool("Write", src, content="a\nb\n" * 995)
        self.assertLess(time.monotonic() - start, 10)
        self.assertIn("`c1`", out["hookSpecificOutput"]["additionalContext"])

    def test_the_note_about_an_old_meta_leaves_no_contract_out(self):
        self.named_covers()
        root = self.repo
        for depth in range(3):
            root = root / f"{depth}{'d' * 100}"
            (root / "docs" / "contract").mkdir(parents=True)
            (root / ".imp.toml").write_text("approvals = 0\n")
            (root / "docs" / "contract" / "c1.md").write_text(
                "---\nid: c1\ncovers: [a.rs::load]\n---\n"
            )
        src = root / "a.rs"
        src.write_text("line 3\n")
        ids = self.many(400)
        stub = Path(self.env["IMP_CONTRACT_MISE"])
        stub.write_text(
            STUB.replace("ans = spec", 'if "--lines" in sys.argv: sys.exit(2)\nans = spec')
        )
        out = self.hook("preflight", self.edit_of("s1", src))
        text = out["hookSpecificOutput"]["additionalContext"]
        self.assertEqual(text.count("mise run meta:bump"), 4)  # one for each repository
        state = json.loads((self.state / "imp-contract" / "s1.json").read_text())
        shown = [i for i in self.named(text, ids) for _ in range(text.count(f"`{i}`"))]
        self.assertEqual(len(shown), len(state["reminded"]))

    def pend(self, session, *paths):
        for path in paths:
            self.hook("pending", self.edit_of(session, path))

    def test_an_error_in_one_repository_does_not_release_the_others(self):
        src = self.nested_repo()
        inner = src.parents[1]
        self.spec({"imp:covers": {"stdout": json.dumps([C1])}, "imp:verify": missing("c1")})
        self.pend("s1", src)
        inner.rename(self.tmp / "gone")
        out = self.stop("s1")
        self.assertIn(str(self.repo), out["reason"])
        self.assertNotIn(str(inner), out["reason"])
        self.assertIn(str(inner), out["systemMessage"])  # released, and named

    def test_stop_ends_within_its_budget(self):
        src = self.nested_repo()
        self.spec(
            {
                "imp:covers": {"stdout": json.dumps([C1])},
                "imp:verify": {"stdout": "{}", "sleep": 60},
            }
        )
        self.pend("s1", src)
        start = time.monotonic()
        out = self.stop("s1", env={"IMP_CONTRACT_STOP_BUDGET": "2"})
        self.assertLess(time.monotonic() - start, 6)
        self.assertIn("已放行", out["systemMessage"])

    def test_stop_verifies_again_what_an_edit_touched_meanwhile(self):
        src = self.named_covers()
        for late in ("c1", "c2"):  # the Contract under verification, and another one
            with self.subTest(late):
                session = f"s-{late}"
                self.spec({"imp:covers": {"stdout": json.dumps([C1])}})
                self.pend(session, src)
                # During the first verification a subagent edits a file of `late`.
                hook = [sys.executable, str(HOOK), "pending"]
                once = self.tmp / f"{late}.done"
                stub = Path(self.env["IMP_CONTRACT_MISE"])
                stub.write_text(
                    STUB.replace(
                        "ans = spec",
                        f"""if task == "imp:verify" and not os.path.exists({str(once)!r}):
    open({str(once)!r}, "w").close()
    import subprocess
    subprocess.run({hook!r}, input={json.dumps(self.edit_of(session, src))!r}, text=True, stdout=subprocess.DEVNULL)
    print({json.dumps({"missing": []})!r}); sys.exit(0)
ans = spec""",
                    )
                )
                self.spec(
                    {
                        "imp:covers": {"stdout": json.dumps([{**C1, "id": late}])},
                        "imp:verify": missing(late),
                    }
                )
                self.assertIn(f"`{late}`", self.stop(session)["reason"])

    def test_two_repositories_share_the_reminder_after_the_edit(self):
        src = self.nested_repo()
        many = [{**C1, "id": f"number-{n}", "title": "y" * 80} for n in range(80)]
        out = self.edit_then_ask("s1", src, "line 1\nX\n", {"stdout": json.dumps([C1, *many])})
        text = out["hookSpecificOutput"]["additionalContext"]
        ids = [c["id"] for c in many]
        self.assertEqual(self.named(text, ids), ids)
        self.assertEqual(text.count("number-79"), 2)  # once for each repository

    def test_a_failure_after_the_edit_keeps_what_was_found_before(self):
        src = self.named_covers()
        done = src.read_text().replace("line 3", "X")
        self.edit_then_ask("s1", src, done, {"stdout": "no json"})
        self.assertIn("`c1`", self.stop("s1")["reason"])

    def test_a_file_that_a_formatter_changed_is_asked_as_a_whole(self):
        src = self.named_covers()
        done = "import x\n" + src.read_text().replace("line 3", "X")
        self.edit_then_ask("s1", src, done, {"stdout": "[]"})
        self.assertEqual(self.covers_args(), [["--lines", "3-3"], []])

    def test_a_contract_that_gains_tests_reaches_the_stop_gate(self):
        self.named_covers()
        contract = self.repo / "docs" / "contract" / "c1.md"
        contract.write_text(contract.read_text() + "line 3\n")
        payload = self.edit_of("s1", contract)
        self.spec({"imp:covers": {"stdout": json.dumps([{**C1, "tests": []}])}, "imp:check": {}})
        self.hook("preflight", payload)
        contract.write_text(contract.read_text().replace("line 3", "X"))
        self.spec(
            {
                "imp:covers": {"stdout": json.dumps([C1])},
                "imp:check": {},
                "imp:verify": missing("c1"),
            }
        )
        self.hook("pending", payload)
        self.assertIn("`c1`", self.stop("s1")["reason"])

    def test_an_attribute_reaches_the_declaration_below_it(self):
        src = self.named_covers()
        src.write_text("#[cfg(all())]\n// note\n\nfn load() {}\nfn other() {}\n")
        self.tool("Edit", src, old_string="all()", new_string="any()")
        self.assertEqual(self.covers_args(), [["--lines", "1-4"]])

    def test_bad_output_for_lines_falls_back_to_the_whole_file(self):
        src = self.named_covers()
        stub = Path(self.env["IMP_CONTRACT_MISE"])
        for bad in ("no json", "null"):
            with self.subTest(bad):
                self.log.unlink(missing_ok=True)
                stub.write_text(
                    STUB.replace(
                        "ans = spec",
                        f'if "--lines" in sys.argv: print({bad!r}); sys.exit(0)\nans = spec',
                    )
                )
                self.hook("pending", self.edit_of(f"p{bad[:2]}", src))
                out = self.hook("preflight", self.edit_of(f"s{bad[:2]}", src))
                self.assertIn("`c1`", out["hookSpecificOutput"]["additionalContext"])

    def test_a_name_that_starts_with_a_sign_is_a_name(self):
        src = self.named_covers()
        (self.repo / "docs" / "contract" / "c1.md").write_text(
            "---\nid: c1\ncovers: [src/a.js::$load]\n---\n"
        )
        self.tool("Edit", src, old_string="line 3", new_string="X")
        self.assertEqual(self.covers_args(), [["--lines", "3-3"]])

    def test_a_repo_whose_contracts_name_no_function_gets_no_lines(self):
        src = self.named_covers()
        (self.repo / "docs" / "contract" / "c1.md").write_text(
            "---\nid: c1\ncovers: [src/**]\n---\n"
        )
        self.tool("Edit", src, old_string="line 3", new_string="X")
        self.assertEqual(self.covers_args(), [[]])

    def test_a_meta_without_lines_falls_back_to_the_whole_file(self):
        src = self.named_covers()
        stub = Path(self.env["IMP_CONTRACT_MISE"])
        stub.write_text(
            STUB.replace(
                "ans = spec",
                'if "--lines" in sys.argv: sys.exit(2)\nans = spec',
            )
        )
        out = self.tool("Edit", src, old_string="line 3", new_string="X")
        text = out["hookSpecificOutput"]["additionalContext"]
        self.assertIn("`c1`", text)
        self.assertIn("mise run meta:bump", text)
        self.assertEqual(self.covers_args(), [["--lines", "3-3"], []])
        # An old meta takes a name for a part of the glob and finds nothing; the note comes once.
        self.spec({"imp:covers": {"stdout": "[]"}})
        self.assertIsNone(self.tool("Edit", src, old_string="line 4", new_string="X"))

    def test_a_second_edit_of_the_file_keeps_the_contracts_of_the_first(self):
        src = self.named_covers()
        c2 = {**C1, "id": "c2"}
        for first, second in (("a", "b"), (None, None)):  # with and without tool_use_id
            with self.subTest(first):
                session = f"s-{first}"

                def run(mode, use, session=session):
                    return self.hook(
                        mode,
                        {
                            "session_id": session,
                            "tool_name": "Edit",
                            "tool_input": {
                                "file_path": str(src),
                                "old_string": "line 3",
                                "new_string": "X",
                            },
                            "cwd": str(self.repo),
                            **({"tool_use_id": use} if use else {}),
                        },
                    )

                self.spec({"imp:covers": {"stdout": json.dumps([C1])}})
                run("preflight", first)
                self.spec({"imp:covers": {"stdout": json.dumps([c2])}})
                run("preflight", second)
                run("pending", first)
                self.spec({"imp:verify": missing("c1")})
                self.assertIn("`c1`", self.stop(session)["reason"])
                state = json.loads(
                    (self.state / "imp-contract" / f"{session}.json").read_text()
                )
                self.assertIn("c1", state["pending"][str(self.repo)])

    def test_an_edit_that_touches_no_contract_leaves_nothing_pending(self):
        src = self.named_covers()
        self.spec({"imp:covers": {"stdout": "[]"}, "imp:verify": missing("c1")})
        self.assertIsNone(self.tool("Edit", src, old_string="line 3", new_string="X"))
        self.edit("pending", src)
        self.assertIsNone(self.stop())

    def test_pending_without_preflight_still_records(self):
        self.spec(
            {"imp:covers": {"stdout": json.dumps([C1])}, "imp:verify": missing("c1")}
        )
        self.edit("pending", self.repo / "src" / "a.py", tool="Write")
        self.assertEqual(self.stop()["decision"], "block")

    def test_contract_edit_runs_check_and_returns_errors(self):
        self.spec(
            {
                "imp:covers": {"stdout": json.dumps([C1])},
                "imp:check": {
                    "exit": 1,
                    "stderr": "docs/contract/c1.md: test not found: t one\n",
                },
            }
        )
        out = self.edit("pending", self.repo / "docs" / "contract" / "c1.md")
        self.assertEqual(out["decision"], "block")
        self.assertIn("test not found: t one", out["reason"])
        self.spec(
            {
                "imp:covers": {"stdout": "[]"},
                "imp:check": {"exit": 1, "stderr": "bad toml"},
            }
        )
        self.assertIn(
            "bad toml", self.edit("pending", self.repo / ".imp.toml")["reason"]
        )
        self.spec({"imp:covers": {"stdout": "[]"}, "imp:check": {}})
        self.assertIsNone(self.edit("pending", self.repo / ".imp.toml"))

    def test_contract_write_shows_blast_once_per_frontmatter(self):
        blast = {
            "contract": "c1",
            "covered": 3,
            "outside": [
                {
                    "entity": "parse",
                    "type": "function",
                    "file": "src/a.rs",
                    "dependents": [
                        {
                            "name": "main",
                            "type": "function",
                            "file": "bin/m.rs",
                            "line": 7,
                        }
                    ],
                }
            ],
            "unseen": [".mise/tasks/x.py"],
            "incomplete": 1,
            "truncated": True,
        }
        self.spec(
            {
                "imp:covers": {"stdout": "[]"},
                "imp:check": {},
                "imp:blast": {"stdout": json.dumps(blast)},
            }
        )
        contract = self.repo / "docs" / "contract" / "c1.md"
        ctx = self.edit("pending", contract)["hookSpecificOutput"]["additionalContext"]
        for want in (
            "`parse`",
            "main（bin/m.rs:7）",
            ".mise/tasks/x.py",
            "1 個 entity",
            "上限",
        ):
            self.assertIn(want, ctx)
        self.assertIsNone(self.edit("pending", contract))
        contract.write_text("---\nid: c1\ncovers: [src/**, lib/**]\n---\n")
        self.assertIsNotNone(self.edit("pending", contract))
        self.assertEqual(self.calls().count("imp:blast"), 2)
        # Another session asks again; behaviors.md and .imp.toml never ask.
        self.assertIsNotNone(self.edit("pending", contract, session="s2"))
        (self.repo / "docs" / "contract" / "behaviors.md").write_text("---\n---\n")
        self.edit("pending", self.repo / "docs" / "contract" / "behaviors.md")
        self.edit("pending", self.repo / ".imp.toml")
        self.assertEqual(self.calls().count("imp:blast"), 3)

    def test_contract_review_nudge_once_per_contract_per_session(self):
        contract = self.repo / "docs" / "contract" / "c1.md"
        empty = {"contract": "c1", "covered": 1, "outside": [], "unseen": []}
        self.spec(
            {
                "imp:covers": {"stdout": "[]"},
                "imp:check": {},
                "imp:blast": {"stdout": json.dumps(empty)},
            }
        )
        on = {"IMP_REVIEW_NUDGE_DISABLE": "0"}

        def pending(path, session="s1", env=on):
            return self.hook(
                "pending",
                {
                    "session_id": session,
                    "tool_name": "Edit",
                    "tool_input": {"file_path": str(path)},
                    "cwd": str(self.repo),
                },
                env=env,
            )

        ctx = pending(contract)["hookSpecificOutput"]["additionalContext"]
        self.assertIn("contract-review", ctx)
        self.assertIn("docs/contract/c1.md", ctx)
        contract.write_text("---\nid: c1\ncovers: [src/**]\n---\n\n# Body changed\n")
        self.assertIsNone(pending(contract))
        self.assertIsNotNone(pending(contract, session="s2"))
        # behaviors.md, .imp.toml and a failing check never nudge.
        (self.repo / "docs" / "contract" / "behaviors.md").write_text("x\n")
        self.assertIsNone(
            pending(self.repo / "docs" / "contract" / "behaviors.md", "s3")
        )
        self.assertIsNone(pending(self.repo / ".imp.toml", "s3"))
        self.spec({"imp:covers": {"stdout": "[]"}, "imp:check": {"exit": 1}})
        self.assertNotIn(
            "contract-review", pending(contract, session="s4").get("reason", "")
        )
        self.state.mkdir(exist_ok=True)
        (self.state / "imp-review-nudge.disabled").write_text("")
        self.spec({"imp:covers": {"stdout": "[]"}, "imp:check": {}})
        self.assertIsNone(pending(contract, session="s5"))

    def test_blast_stays_quiet_without_findings_errors_or_when_disabled(self):
        contract = self.repo / "docs" / "contract" / "c1.md"
        empty = {"contract": "c1", "covered": 1, "outside": [], "unseen": []}
        self.spec(
            {
                "imp:covers": {"stdout": "[]"},
                "imp:check": {},
                "imp:blast": {"stdout": json.dumps(empty)},
            }
        )
        self.assertIsNone(self.edit("pending", contract))
        self.spec(
            {
                "imp:covers": {"stdout": "[]"},
                "imp:check": {},
                "imp:blast": {"exit": 2, "stderr": "sem not found: sem"},
            }
        )
        self.assertIsNone(self.edit("pending", contract, session="s2"))
        self.assertIn("sem not found", self.audit()[-1]["error"])
        before = self.calls().count("imp:blast")
        self.assertIsNone(
            self.hook(
                "pending",
                {
                    "session_id": "s3",
                    "tool_name": "Edit",
                    "tool_input": {"file_path": str(contract)},
                },
                env={"IMP_BLAST_DISABLE": "1"},
            )
        )
        self.state.mkdir(exist_ok=True)
        (self.state / "imp-blast.disabled").write_text("")
        self.assertIsNone(self.edit("pending", contract, session="s4"))
        self.assertEqual(self.calls().count("imp:blast"), before)
        # imp:check still ran for both.
        self.assertEqual(self.calls()[-1], "imp:check")

    # ---- boundary --------------------------------------------------------------------------

    def test_loop_guard_releases_on_third_identical_stop(self):
        self.spec(
            {"imp:covers": {"stdout": json.dumps([C1])}, "imp:verify": missing("c1")}
        )
        self.edit_both(self.repo / "src" / "a.py")
        self.assertEqual(self.stop()["decision"], "block")
        self.assertEqual(self.stop()["decision"], "block")
        out = self.stop()
        self.assertNotIn("decision", out)
        self.assertIn("c1", out["systemMessage"])
        self.assertEqual(self.audit()[-1]["event"], "loop-release")
        self.assertIsNone(self.stop())  # pending cleared after release

    def test_changing_missing_set_resets_same_but_total_caps(self):
        c2 = {**C1, "id": "c2"}
        self.spec(
            {
                "imp:covers": {"stdout": json.dumps([C1, c2])},
                "imp:verify": missing("c1"),
            }
        )
        self.edit_both(self.repo / "src" / "a.py")
        for i in range(5):
            self.spec({"imp:verify": missing("c1" if i % 2 else "c2")})
            self.assertEqual(self.stop()["decision"], "block", i)
        self.assertIn("systemMessage", self.stop())
        self.assertEqual(self.audit()[-1]["total"], 6)

    def test_forced_limits_release_on_first_stop(self):
        self.spec(
            {"imp:covers": {"stdout": json.dumps([C1])}, "imp:verify": missing("c1")}
        )
        self.edit_both(self.repo / "src" / "a.py")
        self.assertIn("systemMessage", self.stop(env={"IMP_CONTRACT_SAME_LIMIT": "1"}))

    def test_git_boundary_stops_root_search(self):
        nested = self.repo / "vendor" / "sub"
        (nested / ".git").mkdir(parents=True)
        (nested / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
        self.assertIsNone(self.edit_both(nested / "x.py"))
        # A worktree or submodule: a .git file whose gitdir has a HEAD.
        wt = self.repo / "wt"
        wt.mkdir()
        (wt / ".git").write_text("gitdir: ../vendor/sub/.git\n")
        self.assertIsNone(self.edit_both(wt / "x.py"))
        self.assertEqual(self.calls(), [])

    def test_stray_git_or_imp_toml_does_not_end_root_search(self):
        self.spec(
            {
                "imp:covers": {"stdout": json.dumps([C1])},
                "imp:check": {"exit": 1, "stderr": "c1: covers changed\n"},
            }
        )
        contract = self.repo / "docs" / "contract" / "c1.md"
        (self.repo / "docs" / ".imp.toml").write_text("x = 1\n")
        out = self.edit("pending", contract)
        self.assertEqual(out["decision"], "block")
        self.assertIn("covers changed", out["reason"])
        (self.repo / "docs" / ".imp.toml").unlink()
        for fake in ("", "x\n", "gitdir: /nonexistent\n"):
            with self.subTest(repr(fake)):
                (self.repo / "docs" / "contract" / ".git").write_text(fake)
                self.assertEqual(
                    self.edit("pending", contract, session=f"s{len(fake)}")["decision"],
                    "block",
                )
        cwds = {json.loads(x)["cwd"] for x in self.log.read_text().splitlines()}
        self.assertEqual(cwds, {str(self.repo)})
        # An empty .git directory is not a repository either.
        (self.repo / "docs" / "contract" / ".git").unlink()
        (self.repo / "src" / "sub" / ".git").mkdir(parents=True)
        out = self.edit("preflight", self.repo / "src" / "sub" / "a.py", session="z")
        self.assertIn("`c1`", out["hookSpecificOutput"]["additionalContext"])

    def test_other_spellings_of_a_contract_still_run_check(self):
        self.spec(
            {
                "imp:covers": {"stdout": "[]"},
                "imp:check": {},
                "imp:blast": {
                    "stdout": json.dumps(
                        {"contract": "c1", "covered": 1, "outside": [], "unseen": ["x"]}
                    )
                },
            }
        )
        contract = self.repo / "docs" / "contract" / "c1.md"
        alias = self.repo / "docs" / "c1-alias.md"
        os.link(contract, alias)
        paths = [alias]
        if (self.repo / "DOCS").exists():  # case-insensitive file system (APFS default)
            paths += [
                self.repo / "docs" / "Contract" / "c1.md",
                self.repo / "docs" / "contract" / "C1.MD",
                self.repo / ".IMP.TOML",
            ]
        for i, p in enumerate(paths):
            with self.subTest(str(p)):
                before = self.calls().count("imp:check")
                self.edit("pending", p, session=f"v{i}")
                self.assertEqual(self.calls().count("imp:check"), before + 1)
        blasts = [
            json.loads(x)["argv"][3:]
            for x in self.log.read_text().splitlines()
            if json.loads(x)["argv"][2] == "imp:blast"
        ]
        self.assertTrue(blasts)
        self.assertEqual({tuple(b) for b in blasts}, {("docs/contract/c1.md",)})

    def test_lexical_spellings_of_a_contract_still_run_check(self):
        # Write/Edit resolve these lexically to c1.md / .imp.toml (verified with the real tools).
        self.spec({"imp:covers": {"stdout": "[]"}, "imp:check": {}})
        c, r = str(self.repo / "docs" / "contract" / "c1.md"), str(self.repo)
        forms = [
            c + "/",
            c + "/.",
            c + "/../c1.md",
            r + "/docs/contract/nope/../c1.md",
            "docs/contract/nope/../c1.md",  # relative to cwd
            r + "/nope/../.imp.toml",
            r + "/.imp.toml/.",
        ]
        for i, p in enumerate(forms):
            with self.subTest(p):
                before = self.calls().count("imp:check")
                self.edit("pending", p, session=f"l{i}")
                self.assertEqual(self.calls().count("imp:check"), before + 1)

    def test_tilde_paths_expand_with_home_not_cwd(self):
        home, elsewhere = self.tmp / "home", self.tmp / "elsewhere"
        home.mkdir()
        elsewhere.mkdir()
        env = {"HOME": str(home)}
        out = self.edit("preflight", "~/../repo/src/a.py", cwd=elsewhere, env=env)
        self.assertIsNotNone(out)
        self.assertIn("`c1`", out["hookSpecificOutput"]["additionalContext"])
        self.spec({"imp:covers": {"stdout": "[]"}, "imp:check": {}})
        before = self.calls().count("imp:check")
        self.edit(
            "pending",
            "~/../repo/docs/contract/c1.md",
            session="t",
            cwd=elsewhere,
            env=env,
        )
        self.assertEqual(self.calls().count("imp:check"), before + 1)

    def test_control_and_bidi_characters_are_stripped(self):
        evil = {**C1, "title": "ok\x1b[31m\u202eevil\u2066"}
        self.spec({"imp:covers": {"stdout": json.dumps([evil])}})
        ctx = self.edit("preflight", self.repo / "src" / "a.py")["hookSpecificOutput"][
            "additionalContext"
        ]
        self.assertIn("ok[31mevil", ctx)
        self.assertFalse(any(c in ctx for c in "\x1b\u202e\u2066"))

    # ---- own lifecycle and failures --------------------------------------------------------

    def test_sentinel_and_env_disable_every_mode(self):
        self.spec(
            {"imp:covers": {"stdout": json.dumps([C1])}, "imp:verify": missing("c1")}
        )
        self.edit_both(self.repo / "src" / "a.py")
        self.assertIsNotNone(self.stop())
        self.assertIsNone(self.stop(env={"IMP_CONTRACT_DISABLE": "1"}))
        (self.state / "imp-contract.disabled").write_text("")
        self.assertIsNone(
            self.edit("preflight", self.repo / "src" / "c.py", session="s9")
        )
        self.assertIsNone(self.stop())
        (self.state / "imp-contract.disabled").unlink()
        self.assertIsNotNone(self.stop())

    def test_helper_failures_release_stop_with_audit(self):
        cases = {
            "verify exit 2": {"imp:verify": {"exit": 2, "stderr": "missing config"}},
            "bad json": {"imp:verify": {"exit": 1, "stdout": "not json"}},
            "no task": {},
            "timeout": {"imp:verify": {"sleep": 5, **missing("c1")}},
        }
        for i, (name, spec) in enumerate(cases.items()):
            with self.subTest(name):
                session = f"f{i}"
                self.spec({"imp:covers": {"stdout": json.dumps([C1])}})
                self.edit_both(self.repo / "src" / "a.py", session)
                self.spec(spec)
                out = self.stop(session, env={"IMP_CONTRACT_TIMEOUT": "1"})
                self.assertIn("systemMessage", out)
                self.assertEqual(self.audit()[-1]["event"], "error-release")

    def test_missing_mise_and_broken_covers_never_block_edits(self):
        self.spec({"imp:covers": {"exit": 2, "stderr": "boom"}})
        self.assertIsNone(self.edit_both(self.repo / "src" / "a.py"))
        self.assertIsNone(self.edit("preflight", self.repo / "src" / "a.py") or None)
        out = self.hook(
            "preflight",
            {
                "session_id": "s",
                "tool_name": "Edit",
                "tool_input": {"file_path": str(self.repo / "src" / "a.py")},
            },
            env={"IMP_CONTRACT_MISE": str(self.tmp / "nope")},
        )
        self.assertIsNone(out)
        self.assertIsNone(self.hook("stop", ["not", "a", "dict"]))

    def test_state_and_audit_targets_refuse_links_and_fifos(self):
        self.spec(
            {"imp:covers": {"stdout": json.dumps([C1])}, "imp:verify": missing("c1")}
        )
        (self.state / "imp-contract").mkdir(parents=True)
        victim = self.tmp / "victim"
        victim.write_text("keep")
        (self.state / "imp-contract" / "s1.json").symlink_to(victim)
        self.assertIsNone(self.edit("preflight", self.repo / "src" / "a.py"))
        self.assertEqual(victim.read_text(), "keep")
        # FIFO as state file: refused without hanging.
        os.mkfifo(self.state / "imp-contract" / "s2.json")
        start = time.monotonic()
        self.assertIsNone(
            self.edit("preflight", self.repo / "src" / "a.py", session="s2")
        )
        self.assertLess(time.monotonic() - start, 10)
        # Audit log as FIFO and as symlink: release still happens, nothing written elsewhere.
        os.mkfifo(self.state / "imp-contract.jsonl")
        self.edit_both(self.repo / "src" / "a.py", "s3")
        self.assertIn(
            "systemMessage", self.stop("s3", env={"IMP_CONTRACT_SAME_LIMIT": "1"})
        )
        (self.state / "imp-contract.jsonl").unlink()
        (self.state / "imp-contract.jsonl").symlink_to(victim)
        self.edit_both(self.repo / "src" / "a.py", "s4")
        self.assertIn(
            "systemMessage", self.stop("s4", env={"IMP_CONTRACT_SAME_LIMIT": "1"})
        )
        self.assertEqual(victim.read_text(), "keep")


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0], "-v", *sys.argv[1:]])
