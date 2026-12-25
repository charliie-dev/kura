"""Tests for tools/ask_audit.py: extract synthetic transcripts, then report."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "ask_audit.py"
sys.path.insert(0, str(ROOT / "tools"))
import ask_audit  # noqa: E402

DOT = "." + "env"  # spelled apart so a dotenv gate does not read this file as a dump command
REASON_A = "gate-a: installs a new package (pkg@1.2.3) in /home/user/proj/x 【third-party note】"
REASON_B = "gate-a: runs sh -c with code built at run time"
GROUP_A = "hook: installs a new package (<pkg>) in <path>"
GROUP_B = "hook: runs sh -c with code built at run time"
OUTPUT_MARK = "TOOL-OUTPUT-MARK"
P = "PreToolUse:Bash hook error: "
DENY_GREP = P + "[grep-gate]: bare grep -r in /a/b\n" + OUTPUT_MARK  # later lines are per-call detail
DENY_DOTENV = P + f"❌ [dotenv-read-gate] 禁止在 Bash 讀取（{DOT}）。替代路徑"


def use(ts, tid, name, **inp):
    return {"type": "assistant", "timestamp": ts, "message": {"content": [{"type": "tool_use", "id": tid, "name": name, "input": inp}]}}


def result(ts, tid, text=OUTPUT_MARK, err=False, **top):
    block = {"type": "tool_result", "tool_use_id": tid, "content": text}
    if err:
        block["is_error"] = True
    return {"type": "user", "timestamp": ts, "message": {"content": [block]}, **top}


def hook(tid, decision, reason):
    out = {"hookSpecificOutput": {"permissionDecision": decision, "permissionDecisionReason": reason}}
    return {"type": "attachment", "attachment": {"type": "hook_success", "toolUseID": tid, "stdout": json.dumps(out)}}


def pd(decision="accept", source="user", code=None, breaker=None):
    d = {"decision": decision, "source": source}
    if code:
        d["reasonCode"] = code
    if breaker:
        d["circuitBreaker"] = breaker
    return {"permissionDecision": d}


REJECT = {"toolDenialKind": "user-rejected", "toolDenialBeforeRun": True}
D1, D2, D3 = "2026-03-02T10:00:", "2026-03-03T09:00:", "2026-03-09T08:00:"  # weeks of 03-02 and 03-09


def bash(ts, tid, cmd="ls", *pre, text=OUTPUT_MARK, top=None, **inp):
    """tool_use, the records in `pre`, then the tool_result five seconds later."""
    return [use(ts + "00Z", tid, "Bash", command=cmd, **inp), *pre, result(ts + "05Z", tid, text, **(top or {}))]


MAIN = [
    *bash(D1, "b1", "x" * 500, hook("b1", "ask", REASON_A), top=pd(code="sandboxOverride")),
    *bash(D1, "b2", "ls", hook("b2", "ask", REASON_B), top=pd(source="user_temporary", code="hook:PreToolUse")),
    # its hook said allow, not ask: the group comes from the built-in breaker
    *bash(D1, "b3", "ls", hook("b3", "allow", "gate-z: allowed thing"), top=pd(source="user_permanent", breaker="dangerousRemoval")),
    *bash(D1, "b4", "ls", dangerouslyDisableSandbox=True, top=pd(code="sandboxOverride")),
    *bash(D1, "b5", "ls", top=pd(code="bashMiss")),
    *bash(D1, "b6", "ls", top=pd()),
    # the real shape of a rejection: no permissionDecision and no hook attachment
    *bash(D1, "b7", "ls", dangerouslyDisableSandbox=True, top=REJECT),
    *bash(D1, "b8", "ls", hook("b8", "ask", REASON_A), top=REJECT),
    # stopped while running (no toolDenialBeforeRun): not a rejection
    *bash(D1, "b9", "ls", top={"toolDenialKind": "user-rejected"}),
    *bash(D1, "b10", "grep -r x .", text=DENY_GREP, top=pd("reject", "hook")),
    *bash(D1, "b11", "cat f", text=DENY_DOTENV, top=pd("reject", "hook")),
    # older transcripts: no permissionDecision, the hook error is only in the text
    *bash(D1, "b12", "grep -r y .", text=DENY_GREP, top={"toolDenialKind": "permission-rule"}),
    *bash(D3, "b13"),
    use(D1 + "00Z", "q1", "AskUserQuestion", questions=[]),
    result(D1 + "30Z", "q1", **pd(code="askUser")),
    use(D3 + "00Z", "q2", "AskUserQuestion", questions=[]),
    result(D3 + "10Z", "q2", "dismissed", err=True),
]
SUB = [
    *bash(D2, "s1"),
    *bash(D2, "s2", "ls", hook("s2", "ask", REASON_A), top=pd()),
    *bash(D2, "s3", "grep -r z .", text=DENY_GREP, top=pd("reject", "hook")),
    use(D2 + "00Z", "sq", "AskUserQuestion"),
    result(D2 + "10Z", "sq", **pd()),
]
# valid JSON that would count as a Bash call if it were parsed (the last duplicate key wins), and an invalid one
API_LINE = '{"type":"api-request","type":"user","timestamp":"2026-03-02T10:00:09Z","message":{"content":[{"type":"tool_result","tool_use_id":"api","content":"x"}]}}'
API_BAD = '{"type":"api-request","body":"unterminated'


def write(path: Path, records, extra=()):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join([*extra, *[json.dumps(r) for r in records]]) + "\n", encoding="utf-8")


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.d = Path(self._tmp.name)

    def run_tool(self, *args, code=0, cwd=None):
        r = subprocess.run([sys.executable, "-IS", str(TOOL), *args], capture_output=True, text=True, encoding="utf-8", cwd=cwd)
        self.assertEqual(r.returncode, code, r.stderr)
        return r

    def report(self, *files, fmt="json", extra=()):
        r = self.run_tool("report", *map(str, files), "--format", fmt, *extra)
        return json.loads(r.stdout) if fmt == "json" else r.stdout


class Audit(Base):
    def setUp(self):
        super().setUp()
        self.main_p = self.d / "proj" / "s1.jsonl"
        self.sub_p = self.d / "proj" / "s1" / "subagents" / "agent-a.jsonl"
        write(self.main_p, MAIN, extra=[API_LINE, API_BAD])
        write(self.sub_p, SUB)
        self.lst = self.d / "list.txt"
        self.lst.write_text(f"{self.main_p}\n{self.sub_p}\n{self.d / 'missing.jsonl'}\nnot a transcript\n")

    def extract(self, out, *extra):
        return self.run_tool("extract", str(self.lst), str(out), *extra)

    def test_counts(self):
        ev = self.d / "a.jsonl"
        r = self.extract(ev)
        self.assertNotIn("unparseable", r.stderr)  # the api-request lines are skipped unparsed
        self.assertIn("1 missing files", r.stderr)
        self.assertIn("1 list lines", r.stderr)
        raw = ev.read_text()
        self.assertNotIn(OUTPUT_MARK, raw)
        self.assertNotIn('"api"', raw)
        events = [json.loads(line) for line in raw.splitlines()]
        # only the fields report reads: no command text, machine, week or tool
        fields = {k: set().union(*(set(e) for e in events if e["k"] == k)) for k in ("bash", "prompt", "deny", "askq")}
        self.assertEqual(fields["bash"], {"k", "pd", "rej", "sub", "ts", "id"})
        self.assertEqual(fields["prompt"], {"k", "accepted", "group", "sub", "ts", "id"})
        self.assertEqual(fields["deny"], {"k", "gate", "rule", "sub", "ts", "id"})
        self.assertEqual(fields["askq"], {"k", "wait_s", "answered", "sub", "ts", "id"})

        rep = self.report(ev)
        got = {p["group"]: (p["accepted"], p["rejected"], p["main"], p["sub"]) for p in rep["prompts"]}
        self.assertEqual(got, {
            GROUP_A: (2, 1, 2, 1),  # b1 and s2 accepted; b8 rejected, and it keeps its own hook reason
            GROUP_B: (1, 0, 1, 0),  # b2, source user_temporary
            "builtin: dangerousRemoval": (1, 0, 1, 0),  # b3, source user_permanent
            "sandbox override": (1, 0, 1, 0),  # b4: dds and no hook reason
            "builtin: bashMiss": (1, 0, 1, 0),
            "unknown": (1, 0, 1, 0),
            "rejected: trigger not recorded": (0, 1, 1, 0),  # b7 has dds but must not be called a sandbox override
        })
        self.assertEqual({(d["gate"], d["rule"]): (d["count"], d["main"], d["sub"]) for d in rep["denials"]}, {
            ("grep-gate", "bare grep -r in <path>"): (3, 2, 1),
            ("dotenv-read-gate", "禁止在 Bash 讀取（…）。替代路徑"): (1, 1, 0),
        })
        q = rep["askq"]
        self.assertEqual((q["count"], q["main"], q["sub"], q["dismissed"]), (3, 2, 1, 1))
        self.assertEqual((q["wait_s_median"], q["wait_s_total"]), (20.0, 40.0))  # answered only: 30 s and 10 s
        main, sub = rep["origin"]["main"], rep["origin"]["sub"]
        cols = ("bash", "accepted", "rejected", "denied", "askq")
        self.assertEqual({k: main[k] for k in cols}, {"bash": 13, "accepted": 6, "rejected": 2, "denied": 3, "askq": 2})
        self.assertEqual({k: sub[k] for k in cols}, {"bash": 3, "accepted": 1, "rejected": 0, "denied": 1, "askq": 1})
        # accepted per flagged Bash call plus rejected per Bash call: 750.0 + 153.8, and 500.0 + 0
        self.assertEqual((main["prompts_per_1k_bash"], main["denied_per_1k_bash"]), (788.5, 230.8))
        self.assertEqual((sub["prompts_per_1k_bash"], sub["denied_per_1k_bash"]), (500.0, 333.3))
        # 8 of main's 11 Bash results (b7, b8 rejected, left out) carry permissionDecision; 2 of sub's 3
        self.assertEqual((main["pd_pct"], sub["pd_pct"]), (72.7, 66.7))
        self.assertEqual(rep["weekly"], [
            {"week": "2026-03-02", "bash": 15, "pd_pct": 76.9, "accepted": 7, "rejected": 2, "denied": 4, "askq": 2},
            {"week": "2026-03-09", "bash": 1, "pd_pct": 0.0, "accepted": None, "rejected": 0, "denied": 0, "askq": 1},  # b13: none
        ])

    def test_since(self):
        full, late = self.d / "full.jsonl", self.d / "late.jsonl"
        self.extract(full)
        self.extract(late, "--since", "2026-03-03")  # the boundary day is kept, 03-02 is dropped
        for rep in (self.report(full, extra=["--since", "2026-03-03"]), self.report(late)):
            self.assertEqual((rep["origin"]["main"]["bash"], rep["origin"]["sub"]["bash"]), (1, 3))
            self.assertIsNone(rep["origin"]["main"]["accepted"])  # its only Bash call carries no permissionDecision
            self.assertIsNone(rep["origin"]["main"]["prompts_per_1k_bash"])
            self.assertEqual([w["week"] for w in rep["weekly"]], ["2026-03-02", "2026-03-09"])
        self.assertEqual(self.report(full, extra=["--since", "2026-04-01"])["prompts"], [])

    def test_since_is_validated(self):
        for bad in ("2026-3-3", "20260303", "yesterday", "2026-03-03T00:00:00Z", "03/03/2026", "2026-02-30"):
            self.run_tool("report", str(self.d / "x"), "--since", bad, code=2)
            self.run_tool("extract", str(self.lst), str(self.d / "x"), "--since", bad, code=2)

    def test_merge_machines(self):
        ev1, ev2 = self.d / "a.jsonl", self.d / "b.jsonl"
        self.extract(ev1)
        self.extract(ev2)  # the same calls seen on a second machine
        self.assertEqual(self.report(ev1, ev2), self.report(ev1))

    def test_text_output(self):
        ev = self.d / "a.jsonl"
        self.extract(ev)
        text = self.report(ev, fmt="text")
        rows = {line.split("  ")[0].strip(): line.split() for line in text.splitlines() if line.strip()}
        self.assertEqual(rows["rejected: trigger not recorded"][-4:], ["0", "1", "1", "0"])
        self.assertEqual(rows["TOTAL"][-4:], ["7", "2", "8", "1"])
        self.assertEqual(rows["main"][1:], ["13", "72.7%", "6", "2", "3", "2", "788.5", "230.8"])
        self.assertEqual(rows["sub"][1:], ["3", "66.7%", "1", "0", "1", "1", "500.0", "333.3"])
        self.assertEqual(rows["2026-03-02"][1:], ["15", "76.9%", "7", "2", "4", "2"])
        self.assertEqual(rows["2026-03-09"][1:], ["1", "0.0%", "n/a", "0", "0", "1"])
        self.assertEqual(rows["grep-gate"][-3:], ["3", "2", "1"])
        self.assertIn("understates rejections", text)
        self.assertIn("1 dismissed", text)
        self.assertIn("median 20.0", text)

    def test_unreadable_input(self):
        out = self.d / "keep.jsonl"
        out.write_text("keep\n")
        bad = self.d / "bad.txt"
        bad.write_text(f"{self.d / 'nope.jsonl'}\nnot a path\n")
        r = self.run_tool("extract", str(bad), str(out), code=1)
        self.assertIn("no transcript could be read", r.stderr)
        self.assertEqual(out.read_text(), "keep\n")
        self.assertEqual([p.name for p in self.d.glob(".ask_audit-*")], [])
        r = self.run_tool("report", str(self.d / "nope.jsonl"), code=1)
        self.assertIn("unreadable files", r.stderr)

    def test_relative_subagent_path(self):
        write(self.d / "subagents" / "r.jsonl", SUB)
        (self.d / "rel.txt").write_text("subagents/r.jsonl\n")
        self.run_tool("extract", "rel.txt", "rel-out.jsonl", cwd=self.d)
        rep = self.report(self.d / "rel-out.jsonl")
        self.assertEqual((rep["origin"]["sub"]["bash"], rep["origin"]["main"]["bash"]), (3, 0))

    def test_odd_records_are_skipped_not_fatal(self):
        odd = [
            {"type": "assistant", "timestamp": D1 + "01Z", "message": "a string"},
            {"type": "user", "timestamp": D1 + "02Z", "message": ["x"]},
            {"type": "attachment", "attachment": "str"},
            {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "t", "content": "x"}]}},  # no timestamp
            use(D1 + "03Z", ["unhashable"], "Bash", command="ls"),
            use(D1 + "04Z", "sur", "Bash", command="echo \ud83d"),  # a lone surrogate is valid JSON
            hook("sur", "ask", "gate-a: bad \ud83d reason"),
            result(D1 + "05Z", "sur", **pd()),
            *bash(D1, "g1", "ls", hook("g1", "ask", REASON_B), top=pd()),
        ]
        p = self.d / "odd.jsonl"
        write(p, odd, extra=["{broken", "[1, 2]", "[" * 100000])
        (self.d / "odd.txt").write_text(f"{p}\n{self.main_p}\n")
        out = self.d / "odd-out.jsonl"
        r = self.run_tool("extract", str(self.d / "odd.txt"), str(out))
        self.assertIn("3 unparseable lines", r.stderr)
        self.assertIn("5 skipped records", r.stderr)
        self.assertTrue(out.read_bytes().isascii())
        rep = self.report(out)
        self.assertIn(GROUP_B, {x["group"] for x in rep["prompts"]})
        self.assertEqual(rep["origin"]["main"]["bash"], 13 + 2)  # the next transcript was still read
        self.assertIn("bad", self.report(out, fmt="text"))  # printing a lone surrogate must not fail

    def test_non_utf8_file_is_read(self):
        p = self.d / "latin.jsonl"
        p.write_bytes(b'\xff\xfe{"type":"user"}\n' + b"\n".join(json.dumps(r).encode() for r in bash(D1, "l1")) + b"\n")
        (self.d / "l.txt").write_text(f"{p}\n")
        self.run_tool("extract", str(self.d / "l.txt"), str(self.d / "l-out.jsonl"))
        self.assertEqual(self.report(self.d / "l-out.jsonl")["origin"]["main"]["bash"], 1)


class Dedupe(Base):
    TS = "2026-03-02T10:00:05Z"

    def prompt(self, i, group, **kw):
        return {"k": "prompt", "ts": self.TS, "id": i, "accepted": True, "group": group, **kw}

    def rep(self, *runs):
        files = []
        for n, rows in enumerate(runs):
            p = self.d / f"e{n}.jsonl"
            p.write_text("".join(json.dumps(r) + "\n" for r in rows))
            files.append(p)
        return self.report(*files)

    def groups(self, rep):
        return {p["group"]: p["accepted"] for p in rep["prompts"]}

    def test_hook_group_beats_other_groups_in_any_order(self):
        plain, hooked = self.prompt("c1", "builtin: hook:PreToolUse"), self.prompt("c1", "hook: wording")
        self.assertEqual(self.groups(self.rep([plain], [hooked])), {"hook: wording": 1})
        self.assertEqual(self.groups(self.rep([hooked], [plain])), {"hook: wording": 1})

    def test_first_seen_wins_otherwise(self):
        a, b = self.prompt("c2", "sandbox override"), self.prompt("c2", "unknown")
        self.assertEqual(self.groups(self.rep([a], [b])), {"sandbox override": 1})
        self.assertEqual(self.groups(self.rep([b], [a])), {"unknown": 1})

    def test_askuserquestion_beats_a_prompt_for_the_same_call(self):
        q = {"k": "askq", "ts": self.TS, "id": "c3", "wait_s": 5.0, "answered": True}
        for runs in ([[q], [self.prompt("c3", "builtin: askUser")]], [[self.prompt("c3", "builtin: askUser")], [q]]):
            rep = self.rep(*runs)
            self.assertEqual((rep["askq"]["count"], rep["prompts"]), (1, []))

    def test_one_bash_and_one_denial_per_call(self):
        bash_ev = {"k": "bash", "ts": self.TS, "id": "c4"}
        deny = {"k": "deny", "ts": self.TS, "id": "c5", "gate": "g", "rule": "r"}
        rep = self.rep([bash_ev, deny], [bash_ev, deny])
        self.assertEqual((rep["origin"]["main"]["bash"], rep["origin"]["main"]["denied"]), (1, 1))

    def test_main_copy_beats_a_subagent_copy_in_either_order(self):
        main = [{"k": "bash", "ts": self.TS, "id": "c7", "sub": False, "pd": True}, self.prompt("c7", "unknown", sub=False)]
        sub = [{"k": "bash", "ts": self.TS, "id": "c7", "sub": True, "pd": True}, self.prompt("c7", "hook: better", sub=True)]
        for runs in ([main, sub], [sub, main]):
            rep = self.rep(*runs)
            self.assertEqual((rep["origin"]["main"]["bash"], rep["origin"]["sub"]["bash"]), (1, 0))
            self.assertEqual([(p["group"], p["main"], p["sub"]) for p in rep["prompts"]], [("unknown", 1, 0)])
        a, b = self.prompt("c8", "unknown", sub=True), self.prompt("c8", "hook: x", sub=True)
        self.assertEqual(self.groups(self.rep([a], [b])), {"hook: x": 1})  # same origin: the hook group still wins

    def test_deny_and_prompt_of_one_call_count_once(self):
        deny = {"k": "deny", "ts": self.TS, "id": "c6", "gate": "g", "rule": "r"}
        rep = self.rep([deny], [self.prompt("c6", "hook: x")])
        self.assertEqual((len(rep["denials"]), len(rep["prompts"])), (0, 1))

    def test_without_an_id_the_timestamp_decides(self):
        a = {"k": "prompt", "ts": self.TS, "accepted": True, "group": "g"}
        later = {**a, "ts": "2026-03-02T10:00:06Z"}
        self.assertEqual(self.groups(self.rep([a], [a], [later])), {"g": 2})


class Rules(Base):
    """One transcript per rule the docstring states, so each rule fails alone."""

    def run_records(self, records, name="r.jsonl", extra=(), sub=False):
        p = self.d / ("subagents" if sub else "x") / name
        write(p, records, extra=extra)
        (self.d / "l.txt").write_text(f"{p}\n")
        out = self.d / "o.jsonl"
        r = self.run_tool("extract", str(self.d / "l.txt"), str(out))
        return self.report(out), r, out

    def counts(self, rep):
        m = rep["origin"]["main"]
        return m["accepted"], m["rejected"], m["denied"]

    def test_user_source_reject_is_a_rejection(self):
        rep, *_ = self.run_records(bash(D1, "a", "ls", hook("a", "ask", REASON_B), top=pd("reject", "user")))
        self.assertEqual(self.counts(rep), (0, 1, 0))
        self.assertEqual(rep["prompts"][0]["group"], GROUP_B)

    def test_hook_accept_is_not_a_denial(self):
        rep, *_ = self.run_records(bash(D1, "a", "ls", top=pd("accept", "hook")))
        self.assertEqual(self.counts(rep), (0, 0, 0))

    def test_old_format_denial_needs_both_conditions(self):
        rep, *_ = self.run_records([
            *bash(D1, "a", text="rule from settings", top={"toolDenialKind": "permission-rule"}),  # not a hook
            *bash(D1, "b", text=DENY_GREP),  # no toolDenialKind
            *bash(D1, "c", text=DENY_GREP, top={"toolDenialKind": "permission-rule"}),
        ])
        self.assertEqual(rep["origin"]["main"]["denied"], 1)

    def test_sunday_belongs_to_the_week_that_started_on_monday(self):
        rep, *_ = self.run_records([*bash("2026-03-08T23:59:", "a"), *bash("2026-03-09T00:00:", "b")])
        self.assertEqual([(w["week"], w["bash"]) for w in rep["weekly"]], [("2026-03-02", 1), ("2026-03-09", 1)])

    def test_first_of_several_hook_asks_names_the_group(self):
        rep, *_ = self.run_records(bash(D1, "a", "ls", hook("a", "ask", REASON_A), hook("a", "ask", REASON_B), top=pd()))
        self.assertEqual(rep["prompts"][0]["group"], GROUP_A)

    def test_breaker_beats_dds_and_dds_beats_reason_code(self):
        rep, *_ = self.run_records([
            *bash(D1, "a", "ls", dangerouslyDisableSandbox=True, top=pd(code="x", breaker="brk")),
            *bash(D1, "b", "ls", dangerouslyDisableSandbox=True, top=pd(code="sandboxOverride")),
        ])
        self.assertEqual({p["group"] for p in rep["prompts"]}, {"builtin: brk", "sandbox override"})

    def test_api_request_line_with_a_space_is_skipped_too(self):
        _, r, _ = self.run_records([], extra=['{"type": "api-request", "body": "unterminated'])
        self.assertNotIn("unparseable", r.stderr)

    def test_main_session_in_a_project_named_subagents_is_main(self):
        p = self.d / "-Users-x-subagents-demo" / "s.jsonl"
        write(p, bash(D1, "a"))
        (self.d / "l.txt").write_text(f"{p}\n")
        self.run_tool("extract", str(self.d / "l.txt"), str(self.d / "o.jsonl"))
        rep = self.report(self.d / "o.jsonl")
        self.assertEqual((rep["origin"]["main"]["bash"], rep["origin"]["sub"]["bash"]), (1, 0))

    def test_fork_copy_of_a_parent_call_stays_with_the_main_session(self):
        call = bash(D1, "dup", "ls", hook("dup", "ask", REASON_B), top=pd())
        sub_p = self.d / "p" / "s" / "subagents" / "fork.jsonl"
        main_p = self.d / "p" / "s.jsonl"
        write(sub_p, call)
        write(main_p, call)
        (self.d / "l.txt").write_text(f"{sub_p}\n{main_p}\n")
        self.run_tool("extract", str(self.d / "l.txt"), str(self.d / "o.jsonl"))
        rep = self.report(self.d / "o.jsonl")
        self.assertEqual((rep["origin"]["main"]["bash"], rep["origin"]["sub"]["bash"]), (1, 0))
        self.assertEqual((rep["prompts"][0]["main"], rep["prompts"][0]["sub"]), (1, 0))

    def test_p90_and_askq_split(self):
        records = []
        for i in range(10):  # waits of 1..10 seconds
            ts = f"2026-03-02T10:{i:02d}:"
            records += [use(ts + "00Z", f"q{i}", "AskUserQuestion"), result(ts + f"{i + 1:02d}Z", f"q{i}", **pd())]
        records += bash(D1, "a", "echo hi", hook("a", "ask", REASON_B), top=pd())
        rep, *_ = self.run_records(records)
        q = rep["askq"]
        self.assertEqual((q["count"], q["main"], q["sub"]), (10, 10, 0))
        self.assertEqual((q["wait_s_p90"], q["wait_s_median"]), (10.0, 5.5))
        text = self.report(self.d / "o.jsonl", fmt="text")
        self.assertIn("(main 10, sub 0)", text)

    def test_old_format_weeks_have_no_accepted_count(self):
        old = [*bash(D1, "o1", "ls", hook("o1", "ask", REASON_A)), *bash(D1, "o2", "ls", top=REJECT)]
        new = [x for i in range(3) for x in bash(D3, f"n{i}", "ls", hook(f"n{i}", "ask", REASON_A), top=pd())]
        rep, r, out = self.run_records([*old, *new])
        self.assertEqual([(w["week"], w["accepted"], w["rejected"]) for w in rep["weekly"]], [("2026-03-02", None, 1), ("2026-03-09", 3, 0)])
        self.assertEqual(rep["origin"]["main"]["accepted"], 3)  # 3 of the 5 Bash results carry it: measurable
        text = self.report(out, fmt="text")
        self.assertRegex(text, r"2026-03-02 +2 +0.0% +n/a +1")
        self.assertIn("accepted prompts are not measurable for: 2026-03-02", text)
        r = self.run_tool("report", str(out))
        self.assertIn("not measurable for: 2026-03-02", r.stderr)
        # the other week lifts the selection as a whole above half
        self.assertEqual(self.report(out)["accepted_not_measurable"], ["2026-03-02"])
        late = self.report(out, extra=["--since", "2026-03-09"])
        self.assertEqual(late["accepted_not_measurable"], [])

    def test_a_week_is_n_a_when_fewer_than_half_of_its_bash_results_carry_a_decision(self):
        def week(day, with_pd):
            recs = []
            for i in range(3):
                recs += bash(day, f"{day}{i}", "ls", top=pd() if i < with_pd else None)
            return recs
        rep, *_ = self.run_records([*week(D1, 1), *week(D3, 2)])  # 1 of 3 carries it, then 2 of 3
        self.assertEqual([(w["week"], w["accepted"]) for w in rep["weekly"]], [("2026-03-02", None), ("2026-03-09", 2)])
        half = bash(D1, "h1", "ls", top=pd()) + bash(D1, "h2", "ls", top=pd()) + bash(D1, "h3") + bash(D1, "h4")
        rep, *_ = self.run_records(half)  # exactly half carries it: measurable
        self.assertEqual((rep["weekly"][0]["accepted"], rep["accepted_not_measurable"]), (2, []))

    def test_totals_are_n_a_when_no_bash_result_has_a_decision(self):
        recs = [*bash(D1, "o1", "ls", top=REJECT), *bash(D1, "o2"), *bash(D1, "o3"), *bash(D1, "o4", "ls", top=pd())]
        rep, r, out = self.run_records(recs)  # the rejected result is left out: 1 of 3 carries it
        m = rep["origin"]["main"]
        self.assertEqual((m["pd_pct"], m["accepted"], m["prompts_per_1k_bash"], m["denied_per_1k_bash"]), (33.3, None, None, 0.0))
        self.assertEqual(rep["accepted_not_measurable"], ["2026-03-02", "main", "selection"])
        self.assertEqual(rep["prompts"][0]["accepted"], None)  # the first table follows the selection
        text = self.report(out, fmt="text")
        self.assertRegex(text, r"main +4 +33.3% +n/a +1 +0 +0 +n/a +0.0")
        self.assertRegex(text, r"TOTAL +n/a +1")
        self.assertIn("selection", text.splitlines()[-1])
        # a rejected result alone says nothing about the format
        rep, *_ = self.run_records(bash(D1, "o1", "ls", top=REJECT))
        self.assertEqual((rep["origin"]["main"]["accepted"], rep["origin"]["main"]["pd_pct"]), (0, None))
        # one accepted and one rejected of two calls are 1000 prompts per 1000 calls
        rep, *_ = self.run_records(bash(D1, "o1", "ls", top=REJECT) + bash(D2, "o2", "ls", top=pd()))
        self.assertEqual(rep["origin"]["main"]["prompts_per_1k_bash"], 1000.0)
        # an accepted prompt with no Bash call to measure it against gives no rate
        rep, *_ = self.run_records(bash(D1, "o1", "ls", top=REJECT)
                                   + [use(D1 + "10Z", "w1", "Write", file_path="x"), result(D1 + "15Z", "w1", **pd())])
        self.assertEqual((rep["origin"]["main"]["accepted"], rep["origin"]["main"]["prompts_per_1k_bash"]), (1, None))

    def test_denial_detail_lines_and_block_content_stay_out_of_events(self):
        blocks = [{"type": "text", "text": DENY_GREP}, {"type": "text", "text": "more"}]
        recs = [use(D1 + "00Z", "a", "Bash", command="ls"), result(D1 + "05Z", "a", blocks, **pd("reject", "hook"))]
        rep, _, out = self.run_records(recs)
        self.assertEqual([(d["gate"], d["rule"]) for d in rep["denials"]], [("grep-gate", "bare grep -r in <path>")])
        self.assertNotIn(OUTPUT_MARK, out.read_text())

    def test_a_call_that_started_before_since_keeps_its_hook_reason(self):
        recs = [use("2026-03-01T23:59:50Z", "a", "Bash", command="ls"), hook("a", "ask", REASON_B),
                result("2026-03-02T00:00:05Z", "a", **pd())]
        p = self.d / "x" / "t.jsonl"
        write(p, recs)
        (self.d / "l.txt").write_text(f"{p}\n")
        self.run_tool("extract", str(self.d / "l.txt"), str(self.d / "o.jsonl"), "--since", "2026-03-02")
        self.assertEqual(self.report(self.d / "o.jsonl")["prompts"][0]["group"], GROUP_B)

    def test_p90_needs_more_than_ten_samples(self):
        recs = []
        for i in range(20):  # waits of 1..20 seconds
            ts = f"2026-03-02T10:{i:02d}:"
            recs += [use(ts + "00Z", f"q{i}", "AskUserQuestion"), result(ts + f"{i + 1:02d}Z", f"q{i}", **pd())]
        rep, *_ = self.run_records(recs)
        self.assertEqual((rep["askq"]["wait_s_p90"], rep["askq"]["wait_s_median"]), (19.0, 10.5))

    def test_no_answered_question_prints_n_a(self):
        rep, _, out = self.run_records(bash(D1, "a"))
        self.assertIn("median n/a, p90 n/a", self.report(out, fmt="text"))

    def test_output_path_that_is_a_directory(self):
        p = self.d / "x" / "t.jsonl"
        write(p, bash(D1, "a"))
        (self.d / "l.txt").write_text(f"{p}\n")
        (self.d / "adir").mkdir()
        r = self.run_tool("extract", str(self.d / "l.txt"), str(self.d / "adir"), code=1)
        self.assertNotIn("Traceback", r.stderr)
        self.assertIn("cannot write", r.stderr)
        self.assertEqual([x.name for x in self.d.glob(".ask_audit-*")] + [x.name for x in (self.d / "adir").iterdir()], [])

    def test_event_kind_that_is_not_a_string_is_counted(self):
        ev = self.d / "e.jsonl"
        ev.write_text(json.dumps({"k": ["x"], "ts": "2026-03-02T10:00:05Z"}) + "\n" + json.dumps({"k": {"a": 1}, "ts": "2026-03-02T10:00:05Z"}) + "\n"
                      + json.dumps({"k": "bash", "ts": "2026-03-02T10:00:05Z", "id": "ok"}) + "\n")
        r = self.run_tool("report", str(ev), "--format", "json")
        self.assertIn("2 unparseable lines", r.stderr)
        self.assertEqual(json.loads(r.stdout)["origin"]["main"]["bash"], 1)

    def test_bash_tool_named_in_lower_case_is_a_bash_call(self):
        recs = [use(D1 + "00Z", "a", "bash", command="ls"), result(D1 + "05Z", "a", **pd())]
        rep, *_ = self.run_records(recs)
        self.assertEqual(rep["origin"]["main"]["bash"], 1)

    def test_first_table_is_n_a_for_the_whole_selection_even_without_prompts(self):
        rep, _, out = self.run_records([*bash(D1, "a"), *bash(D1, "b"), *bash(D1, "c")])
        self.assertEqual((rep["prompts"], rep["accepted_not_measurable"]), ([], ["2026-03-02", "main", "selection"]))
        self.assertRegex(self.report(out, fmt="text"), r"TOTAL +n/a +0 +n/a +n/a")
        # with prompts: accepted, main and sub are all null, rejected stays a count
        rep, *_ = self.run_records([*bash(D1, "a"), *bash(D1, "b"), *bash(D1, "c", "ls", hook("c", "ask", REASON_B), top=pd()),
                                    *bash(D1, "d", "ls", top=REJECT)])
        self.assertEqual(sorted((p["accepted"], p["rejected"], p["main"], p["sub"]) for p in rep["prompts"]),
                         [(None, 0, None, None), (None, 1, None, None)])

    def test_user_rejected_result_with_a_decision_is_left_out_of_the_share(self):
        recs = [*bash(D1, "a", "ls", top=pd("reject", "user")), *bash(D1, "b"), *bash(D1, "c", "ls", top=pd())]
        rep, *_ = self.run_records(recs)  # 1 of the 2 results that are not rejected carries it: exactly half
        self.assertEqual(rep["origin"]["main"]["pd_pct"], 50.0)

    def test_median_is_rounded(self):
        recs = []
        for i, secs in enumerate(("00.100", "00.200")):
            ts = f"2026-03-02T10:{i:02d}:"
            recs += [use(ts + "00Z", f"q{i}", "AskUserQuestion"), result(ts + secs + "Z", f"q{i}", **pd())]
        rep, *_ = self.run_records(recs)
        self.assertEqual(rep["askq"]["wait_s_median"], 0.2)  # 0.15000000000000002 before rounding

    def test_zero_bash_calls_give_no_rates(self):
        rep, *_ = self.run_records([use(D1 + "00Z", "e", "Edit"), result(D1 + "05Z", "e", **pd())], sub=True)
        s = rep["origin"]["sub"]
        self.assertEqual((s["bash"], s["accepted"], s["prompts_per_1k_bash"], s["denied_per_1k_bash"]), (0, 1, None, None))
        self.assertIn("n/a", self.report(self.d / "o.jsonl", fmt="text"))

    def test_tool_results_without_a_tool_use_are_counted(self):
        _, r, _ = self.run_records([result(D1 + "05Z", "ghost", **pd()), *bash(D1, "ok")])
        self.assertIn("1 tool results without a tool_use", r.stderr)

    def test_symlinked_output_updates_its_target(self):
        target = self.d / "synced" / "events.jsonl"
        target.parent.mkdir()
        target.write_text("OLD\n")
        link = self.d / "events.jsonl"
        link.symlink_to(target)
        p = self.d / "x" / "t.jsonl"
        write(p, bash(D1, "a"))
        (self.d / "l.txt").write_text(f"{p}\n")
        self.run_tool("extract", str(self.d / "l.txt"), str(link))
        self.assertTrue(link.is_symlink())
        self.assertIn('"bash"', target.read_text())

    def test_missing_output_directory_is_a_one_line_error(self):
        p = self.d / "x" / "t.jsonl"
        write(p, bash(D1, "a"))
        (self.d / "l.txt").write_text(f"{p}\n")
        r = self.run_tool("extract", str(self.d / "l.txt"), str(self.d / "nodir" / "o.jsonl"), code=1)
        self.assertNotIn("Traceback", r.stderr)
        self.assertIn("cannot write", r.stderr)

    def test_directory_named_like_a_transcript_is_unreadable_not_missing(self):
        (self.d / "dir.jsonl").mkdir()
        p = self.d / "x" / "t.jsonl"
        write(p, bash(D1, "a"))
        (self.d / "l.txt").write_text(f"{self.d / 'dir.jsonl'}\n{p}\n")
        r = self.run_tool("extract", str(self.d / "l.txt"), str(self.d / "o.jsonl"))
        self.assertIn("1 unreadable files", r.stderr)
        self.assertNotIn("missing", r.stderr)

    def test_incomplete_event_lines_are_counted_not_fatal(self):
        ev = self.d / "e.jsonl"
        rows = [
            {"k": "prompt", "ts": "2026-03-02T10:00:05Z", "id": "a", "accepted": True},
            {"k": "prompt", "ts": "2026-03-02T10:00:05Z", "id": "d", "group": "g"},  # no outcome
            {"k": "deny", "ts": "2026-03-02T10:00:05Z", "id": "b"},
            {"k": "bash", "ts": 1772445605, "id": "c"},
            {"k": "nonsense", "ts": "2026-03-02T10:00:05Z"},
            {"k": "bash", "ts": "2026-03-02T10:00:05Z", "id": "ok"},
        ]
        ev.write_text("".join(json.dumps(r) + "\n" for r in rows) + "{broken\n")
        r = self.run_tool("report", str(ev), "--format", "json")
        self.assertIn("6 unparseable lines", r.stderr)
        self.assertEqual(json.loads(r.stdout)["origin"]["main"]["bash"], 1)
        (self.d / "dir.jsonl").mkdir()
        r = self.run_tool("report", str(self.d / "dir.jsonl"), str(ev), "--format", "json")
        self.assertIn("1 unreadable files", r.stderr)

    def test_long_fields_are_capped(self):
        big = "z" * 5000
        recs = [
            use(D1 + "00Z", big, big, command="ls"),
            result(D1 + "05Z", big, **pd(code=big, breaker=None)),
            *bash(D1, "k", "ls", top=pd(code="c", breaker=big)),
        ]
        recs[0]["timestamp"] = D1 + "00Z"
        recs[1]["timestamp"] = D1 + "05Z" + big
        recs.append({"type": "user", "timestamp": D1 + "06Z" + big, "message": {"content": [{"type": "tool_result", "tool_use_id": "k", "content": "x"}]}})
        _, _, out = self.run_records(recs)
        for line in out.read_text().splitlines():
            e = json.loads(line)
            for f in ("ts", "id"):
                self.assertLessEqual(len(e.get(f) or ""), 128)
            self.assertLessEqual(len(e.get("group", "")), ask_audit.LABEL_CAP)
        # labels from foreign events files are capped in the report as well
        ev = self.d / "f.jsonl"
        ev.write_text(json.dumps({"k": "deny", "ts": "2026-03-02T10:00:05Z", "id": "a", "gate": big, "rule": big}) + "\n"
                      + json.dumps({"k": "prompt", "ts": "2026-03-02T10:00:05Z", "id": "b", "group": big, "accepted": True}) + "\n")
        rep = self.report(ev)
        self.assertLessEqual(len(rep["prompts"][0]["group"]), ask_audit.LABEL_CAP)
        self.assertLessEqual(len(rep["denials"][0]["rule"]), ask_audit.LABEL_CAP)


class Grouping(unittest.TestCase):
    def test_reason_group(self):
        g = ask_audit.reason_group
        self.assertEqual(g("gate-b: brand new rule at /a/b/c 【note】"), "brand new rule at <path>")
        self.assertEqual(g("⚠️ [some-gate] reads a secret at /a/b 【note】"), "reads a secret at <path>")
        self.assertEqual(g("[some-gate] reads a secret at /c/d"), "reads a secret at <path>")
        # operations of a cloud CLI are the rule, hyphenated or not
        for op in ("ec2 run-instances", "ec2 terminate-instances", "s3 cp", "s3 rm"):
            self.assertEqual(g(f"gate-b: aws {op} changes cloud state"), f"aws {op} changes cloud state")
        # bashka rules that name a tool or a flag
        self.assertEqual(g("Policy guard: tee writing under /tmp"), g("Policy guard: cp writing under /var/tmp"))
        self.assertEqual(g("Policy guard: signing disabled with --no-gpg-sign"), "signing disabled with <flag>")
        self.assertEqual(g("Policy guard: signing disabled with -c tag.gpgSign=0"), "signing disabled with <flag>")
        self.assertEqual(g("gate-b: runs @scope/pkg@2.0.0 and tool==1.4"), "runs <pkg> and <pkg>")
        self.assertEqual(len(g("gate-b: " + "w" * 200)), 60)
        self.assertEqual(g(""), "(empty reason)")
        # backend:spec and name@version words, relative paths, varying operands
        self.assertEqual(g("gate-b: tool x aqua:acme/lint@latest fetches a package"), "tool x fetches a package")
        self.assertEqual(g("gate-b: tool x pipx:some-lint@latest fetches a package"), "tool x fetches a package")
        self.assertEqual(g("gate-b: tool x reg:host.example/o/n fetches a package"), "tool x fetches a package")
        self.assertEqual(g("gate-b: cp writes envs/a/b.json, a setting"), "cp writes <path>, a setting")
        self.assertEqual(g("gate-b: cp writes /abs/a/b.json, a setting"), "cp writes <path>, a setting")
        # per-call tails
        self.assertEqual(g("gate-b: --env prod targets prod: ./deploy.sh --env prod"), "--env prod targets prod")
        self.assertEqual(g("gate-b: write on prod host host-a: tee /etc/motd"), "write on prod host")
        self.assertEqual(g("gate-b: write on prod host host-b: sed -i s/a/b/ f"), "write on prod host")
        # a production host or server name never splits a rule
        self.assertEqual(g("gate-b: interactive ssh session on prod host db1"), g("gate-b: interactive ssh session on prod host db2.example.com"))
        self.assertEqual(g("gate-b: interactive ssh session on prod host db1"), "interactive ssh session on prod host")
        self.assertEqual(g("gate-b: a script is piped into an ssh session on prod host database-primary-eu"),
                         g("gate-b: a script is piped into an ssh session on prod host database-primary-us"))
        self.assertEqual(g("gate-b: MCP tool t on prod server srv-a may change prod"), "MCP tool t on prod server may change prod")
        # infrastructure state: only the tool and its first operand
        self.assertEqual(g("gate-b: terraform apply plan.out changes infrastructure state"), "terraform apply")
        self.assertEqual(g("gate-b: terraform apply tfplan changes infrastructure state"), "terraform apply")
        self.assertEqual(g("gate-b: aws lambda invoke changes cloud state"), "aws lambda invoke changes cloud state")
        # dotfile names, joined reasons, full-width parentheses
        self.assertEqual(g("gate-b: Read reads .netrc, a credential path"), "Read reads <path>, a credential path")
        self.assertEqual(g("gate-b: sudo runs as root; tool adds a new package"), "sudo runs as root")
        self.assertEqual(g("gate-b: no file（apps/web/x）here"), g("gate-b: no file（y）here"))
        # words that are only English are not operands
        self.assertEqual(g("gate-b: could not snapshot local changes before git reset --hard"),
                         "could not snapshot local changes before git reset --hard")
        self.assertEqual(g("gate-b: nix profile install adds a package"), "nix profile install adds a package")

    def test_deny_group(self):
        d = ask_audit.deny_group
        for prefix in ("", P, "<error>" + P):
            self.assertEqual(d(prefix + "[grep-gate]: bare grep -r in /a/b")[0], "grep-gate")
        a = d(P + f"❌ [dotenv-read-gate] 禁止在 Bash 讀取（{DOT}）。替代")
        self.assertEqual(a, ("dotenv-read-gate", "禁止在 Bash 讀取（…）。替代"))
        self.assertEqual(a, d(P + f"❌ [dotenv-read-gate] 禁止在 Bash 讀取（apps/web/{DOT}.local）。替代"))
        self.assertEqual(d("imp-permit-gate：這次修改會放寬 docs/c.md，需要")[0], "imp-permit-gate")
        # only the first line is the rule; the reasons below it vary per call
        one = d("imp-permit-gate：這次修改會放寬 docs/c.md，需要簽發 permit：\n- test removed: a\n放寬要同意。")
        self.assertEqual(one, d("imp-permit-gate：這次修改會放寬 docs/e.md，需要簽發 permit：\n- approvals lowered: 1 -> 0\n放寬要同意。"))
        self.assertEqual(d("imp-permit-gate 內部錯誤（ValueError）"), ("imp-permit-gate", "內部錯誤（…）"))
        self.assertEqual(d("imp-permit-gate：這次修改"), ("imp-permit-gate", "這次修改"))  # no leading colon in the rule
        self.assertEqual(d("imp-permit-gate：這次修改會放寬 docs/c.md，需要"), d("imp-permit-gate：這次修改會放寬 docs/e.md，需要"))
        self.assertEqual(d("偵測到對 `~` 執行遞迴搜尋")[0], "code-search-root-gate")
        one = d("Policy guard: failure of pytest discarded with || true. x")
        self.assertEqual(one, d("Policy guard: failure of mise run test discarded with || true. x"))
        self.assertEqual(one[0], "Policy guard")
        hidden = d("Policy guard: exit status of vitest hidden by | tail without pipefail. The original command was not run. A test")
        self.assertEqual(hidden, d("Policy guard: exit status of mise run hidden by | rg without pipefail. The original command was not run. A test"))
        later = d("Policy guard: exit status of go test overwritten by a later command. The original command was not run. A test")
        self.assertEqual(later, d("Policy guard: exit status of mise run overwritten by a later command. The original command was not run. A test"))
        git = d("Policy guard: git push inside a compound or wrapped command. The original command was not run. A test")
        self.assertEqual(git, d("Policy guard: git worktree add inside a compound or wrapped command. The original command was not run. A test"))
        self.assertEqual(len({one, hidden, later, git}), 4)
        # the closing sentence follows only the last of several reasons
        self.assertEqual(hidden, d("Policy guard: exit status of ruff hidden by | head without pipefail; git push inside a compound or wrapped command. The original command was not run. A test"))
        # the gate prefix is stripped once: nested colons stay in the rule
        self.assertNotEqual(d("[g]: rule one: details"), d("[g]: rule two: details"))
        self.assertEqual(d("no gate name here")[0], "(unnamed)")


if __name__ == "__main__":
    unittest.main()
