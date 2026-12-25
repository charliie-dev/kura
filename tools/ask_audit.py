"""Audit how often Claude Code sessions were interrupted for permission, from session transcripts.

    python3 -IS tools/ask_audit.py extract <path-list-file> <out.jsonl> [--since YYYY-MM-DD]
    python3 -IS tools/ask_audit.py report <events.jsonl>... [--since YYYY-MM-DD] [--format text|json]

extract reads Claude Code transcripts (.jsonl) and writes one compact event per line. The list
file holds one transcript path per line (for example the output of `ccsi ls --vendor cc`); directories are
never walked. Lines that start with `{"type":"api-request` are skipped unparsed (they are most of
the bytes). Events carry no tool output and no command text. A record
that cannot be handled is skipped and counted, never fatal; the counts go to stderr, and the
events file is written under a temporary name and renamed on success (a symlinked output keeps
pointing at the file that gets the new content). Exit status is 1 when no transcript could be read.
Events are a Bash call (`bash`), a prompt, a denial or a question (`askq`): one tool call yields
zero, one or two of them.

All dates, `--since` and the weeks (Monday start) use the date written in the record's timestamp,
which Claude Code always writes in UTC (`...Z`).

report merges event files (for example one per machine), drops events seen twice and prints:

1. Permission prompts the user answered, grouped by what triggered them, with accepted and
   rejected counts. Rules this relies on:
   - a tool-result record carries `permissionDecision` {decision, source, reasonCode,
     circuitBreaker}; a `source` starting with `user` means a prompt was answered;
   - a rejected prompt usually has no `permissionDecision`: it is the record with
     `toolDenialKind == "user-rejected"` and `toolDenialBeforeRun` true (without that flag it was a
     stop while running, not a rejection);
   - the group comes from the hook's own reason (the `hook_success` attachment for that tool call,
     `stdout` JSON with `hookSpecificOutput.permissionDecision == "ask"`), not from `reasonCode`:
     with `dangerouslyDisableSandbox` the transcript says `sandboxOverride` even if a hook asked.
     The group is derived from the reason text (see `reason_group`): a new rule gets a group of its
     own, and one whose text carries per-call operands may need a regex to merge into one row;
   - Claude Code stores the `hook_success` attachment only for calls that then ran, so a rejected
     prompt has no hook reason and, usually, no `permissionDecision` either. Such rejections are
     not guessed at: they are grouped as `rejected: trigger not recorded`, so most rejections are
     unattributed and the per-trigger rejected column understates them;
   - AskUserQuestion answers also look like user-answered decisions; they are reported apart
     (count, dismissed count, and seconds from tool_use to tool_result of the answered ones).
2. Calls a hook denied, grouped by gate and rule (from the tool result text).
3. The same counts for main sessions versus subagents (transcript path contains `subagents/`),
   per 1000 Bash calls, and per week.

Old transcripts carry no `permissionDecision`, so accepted prompts cannot be seen in them while
rejections and denials can. Each `bash` event records whether its tool result carried one (a
user-rejected result never does, so rejected ones are left out of this share). The `pd%` column of
the origin and week tables is that share. When fewer than half of the Bash results of a week, of an
origin or of the whole selection carry it, accepted and the prompt rate print as n/a (null in
JSON); the first table's accepted, main and sub columns and their TOTAL go n/a when the whole
selection is not measurable. The prompt rate is accepted (scaled up by the share of calls that carry
the flag) plus rejected, per 1000 Bash calls; it is n/a too over zero Bash calls, and when there are
accepted prompts but no Bash call that carries the flag.

Duplicates: one event per (kind, tool call id); prompt, denial and AskUserQuestion events of a
call share one slot (an AskUserQuestion beats a prompt, a `hook:` group beats other groups, else
the first seen wins; a copy from a main transcript beats one from a `subagents/` transcript, as a
fork-type subagent file can hold copies of its parent's calls), so overlapping extracts count once.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import statistics
import sys
import tempfile
from collections import Counter, defaultdict
from datetime import date, datetime, timedelta
from pathlib import Path

SKIP_PREFIXES = ('{"type":"api-request', '{"type": "api-request')
GROUP_CAP = 60
LABEL_CAP = GROUP_CAP + 9  # room for a `builtin: ` or `hook: ` prefix
FIELD_CAP = 128
BASH_NAMES = ("Bash", "bash")  # a subagent transcript in the recorded data names the tool in lower case

REJECTED_UNKNOWN = "rejected: trigger not recorded"
TOKEN_RE = re.compile(r"^(?P<pre>[(\[\"'`]*)(?P<core>.*?)(?P<post>[,.;:)\]\"'`]*)$", re.S)
# name@version, name==1.2, or backend:spec (mise x aqua:owner/tool); checked before the path rule
PKG_WORD_RE = re.compile(r"^(?:\S*[\w.-]@[^\s@]+|\S+(?:==|>=|<=|~=)\S+|[A-Za-z][\w.-]*:[^\s:]\S*)$")
DOTFILE_RE = re.compile(r"^\.[A-Za-z][\w.-]*$")
# `<tool> <subcommand> <backend:package> fetches ...`: the package varies per call
FETCHES_RE = re.compile(r"^(\S+ \S+) (?![a-z]+ )\S+ (?=fetches\b)")
TARGETS_PROD_RE = re.compile(r"\btargets prod:.*$")
PROD_HOST_RE = re.compile(r"\bwrite on prod host [^\s:]+:.*$")
PROD_NAME_RE = re.compile(r"\b(prod (?:host|server)) [^\s:,;]+")
INFRA_STATE_RE = re.compile(r"^(\S+ \S+)(?: \S+)* changes infrastructure state\.?$")
FULLWIDTH_PAREN_RE = re.compile(r"（[^）]*）")
DISCARDED_RE = re.compile(r"\bfailure of .+? discarded with\b")
# bashka names the check, the pager and the git operation in its rules: one row per rule
EXIT_HIDDEN_RE = re.compile(r"\bexit status of .+? hidden by \| \S+ without pipefail")
EXIT_OVERWRITTEN_RE = re.compile(r"\bexit status of .+? overwritten by a later command")
GIT_COMPOUND_RE = re.compile(r"\bgit [\w -]+? inside a compound or wrapped command")
WRITING_UNDER_RE = re.compile(r"^\S+ writing under\b")
SIGNING_RE = re.compile(r"\bsigning disabled with .+$")
GATE_WORD_RE = re.compile(r"^([\w-]{1,40}-gate)(?=\W)")
GATE_PREFIX_RE = re.compile(r"^(?:[\w .\[\]-]{1,40}: |[\w .\[\]-]{1,40}：)")
HOOK_ERR_RE = re.compile(r"^(?:<error>)?PreToolUse:[\w.-]+ hook error: ")
BRACKET_GATE_RE = re.compile(r"^[^\w\[]{0,6}\[([^\]]{1,200})\]\s*[:：]?\s*")
SEARCH_GATE = "code-search-root-gate"
SEARCH_OPENING = "偵測到"


def parse_date(s: str) -> str:
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
        raise argparse.ArgumentTypeError(f"{s!r} is not a YYYY-MM-DD date")
    try:
        date.fromisoformat(s)
    except ValueError as e:
        raise argparse.ArgumentTypeError(f"{s!r} is not a real date") from e
    return s


def ts_epoch(s: object) -> float | None:
    if not isinstance(s, str):
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def week_of(ts: str) -> str:
    try:
        d = date.fromisoformat(ts[:10])
    except ValueError:
        return "?"
    return (d - timedelta(days=d.weekday())).isoformat()


def flat_text(content: object) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for x in content:
            if isinstance(x, dict) and x.get("type") == "text":
                parts.append(x.get("text") or "")
        return "\n".join(parts)
    return ""


def _normalize(r: str) -> str:
    r = FULLWIDTH_PAREN_RE.sub("（…）", r)
    words = []
    for w in r.split(" "):
        core = (m := TOKEN_RE.match(w)).group("core")
        if core and PKG_WORD_RE.match(core):
            core = "<pkg>"
        elif "/" in core or DOTFILE_RE.match(core):
            core = "<path>"
        words.append(m.group("pre") + core + m.group("post"))
    r = DISCARDED_RE.sub("failure of <command> discarded with", " ".join(words))
    r = EXIT_HIDDEN_RE.sub("exit status of <check> hidden by a pipe without pipefail", r)
    r = EXIT_OVERWRITTEN_RE.sub("exit status of <check> overwritten by a later command", r)
    r = GIT_COMPOUND_RE.sub("git <operation> inside a compound or wrapped command", r)
    r = INFRA_STATE_RE.sub(r"\1", r)
    r = WRITING_UNDER_RE.sub("<command> writing under", r)
    r = SIGNING_RE.sub("signing disabled with <flag>", r)
    r = FETCHES_RE.sub(r"\1 ", r)
    return r[:GROUP_CAP].strip() or "(empty reason)"


def _first_reason(text: str) -> str:
    """One reason: collapse blanks, cut the third-party note, take the first of `; `-joined ones,
    and cut the per-call tail after `targets prod:` and `write on prod host <host>:`."""
    r = " ".join(text.split()).split("【", 1)[0].split("; ", 1)[0].strip()
    r = TARGETS_PROD_RE.sub("targets prod", r)
    return PROD_NAME_RE.sub(r"\1", PROD_HOST_RE.sub("write on prod host", r))


def reason_group(reason: str) -> str:
    """Group key for a hook's ask reason, derived from the text alone."""
    r = _first_reason(reason)
    if (m := BRACKET_GATE_RE.match(r)):
        return _normalize(r[m.end():])
    return _normalize(GATE_PREFIX_RE.sub("", r, count=1))


def deny_group(text: str) -> tuple[str, str]:
    """(gate, rule) from a hook denial's tool-result text."""
    # the rule is on the first line; later lines carry per-call details
    r = HOOK_ERR_RE.sub("", " ".join(text.strip().split("\n", 1)[0].split()), count=1)
    if (m := BRACKET_GATE_RE.match(r)):
        gate, r = _normalize(m.group(1)), r[m.end():]
    elif r.startswith(SEARCH_OPENING):
        gate = SEARCH_GATE
    elif (m := GATE_WORD_RE.match(r)) and not r[m.end():].startswith((":", "：")):
        gate, r = m.group(1), r[m.end():]
    elif (m := GATE_PREFIX_RE.match(r)):
        gate, r = m.group(0).rstrip(" :：").strip(), r[m.end():]
    else:
        gate = "(unnamed)"
    # bashka appends this sentence only to the last of several reasons
    return gate, _normalize(_first_reason(r).split(". The original command was not", 1)[0])


def ask_reason(stdout: str) -> tuple[str | None, str]:
    try:
        j = json.loads(stdout)
        hso = j.get("hookSpecificOutput") or {}
        return hso.get("permissionDecision"), str(hso.get("permissionDecisionReason") or "")
    except (ValueError, AttributeError):
        return None, ""


def is_sub_path(path: str) -> bool:
    return "/subagents/" in "/" + path


class FileState:
    def __init__(self, path: str, since: str, stats: Counter) -> None:
        self.stats = stats
        self.sub = is_sub_path(path)
        self.since = since
        self.uses: dict[str, dict] = {}
        self.hooks: dict[str, list[str]] = defaultdict(list)
        self.events: list[dict] = []


def handle_record(o: dict, st: FileState) -> None:
    t, ts = o.get("type"), o.get("timestamp")
    if t == "assistant":
        for c in (o.get("message") or {}).get("content") or []:
            if isinstance(c, dict) and c.get("type") == "tool_use":
                inp = c.get("input") if isinstance(c.get("input"), dict) else {}
                st.uses[c.get("id")] = {"name": c.get("name"), "dds": bool(inp.get("dangerouslyDisableSandbox")), "ts": ts}
    elif t == "attachment":
        a = o.get("attachment") or {}
        so = a.get("stdout")
        if a.get("toolUseID") and isinstance(so, str) and "permissionDecision" in so:
            dec, reason = ask_reason(so)
            if dec == "ask":
                st.hooks[a["toolUseID"]].append(reason)
    elif t == "user":
        content = (o.get("message") or {}).get("content")
        if not isinstance(content, list):
            return
        results = [tr for tr in content if isinstance(tr, dict) and tr.get("type") == "tool_result"]
        if not results:
            return
        if not isinstance(ts, str):
            raise ValueError("tool result without a timestamp")
        if ts[:10] < st.since:
            return
        pd = o.get("permissionDecision") if isinstance(o.get("permissionDecision"), dict) else {}
        found = []
        orphans = 0
        for tr in results:
            tid = tr.get("tool_use_id")
            use = st.uses.get(tid)
            orphans += use is None
            for e in classify(o, tr, pd, use or {}, st.hooks):
                found.append({**e, "sub": st.sub, "ts": ts[:FIELD_CAP], "id": tid[:FIELD_CAP] if isinstance(tid, str) else None})
        st.events.extend(found)
        st.stats["tool results without a tool_use"] += orphans


def extract_file(path: str, since: str, stats: Counter) -> list[dict]:
    st = FileState(path, since, stats)
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            if line.startswith(SKIP_PREFIXES) or not line.strip():
                continue
            try:
                o = json.loads(line)
            except (ValueError, RecursionError):
                stats["unparseable lines"] += 1
                continue
            if not isinstance(o, dict):
                stats["unparseable lines"] += 1
                continue
            try:
                handle_record(o, st)
            except Exception:  # one odd record must not stop the audit
                stats["skipped records"] += 1
    return st.events


def classify(o: dict, tr: dict, pd: dict, use: dict, hooks: dict[str, list[str]]) -> list[dict]:
    name = use.get("name")
    tid = tr.get("tool_use_id")
    text = flat_text(tr.get("content"))
    out: list[dict] = []
    a, b = ts_epoch(use.get("ts")), ts_epoch(o.get("timestamp"))
    secs = round(b - a, 1) if a is not None and b is not None else None
    src, dec = pd.get("source"), pd.get("decision")
    user_answered = isinstance(src, str) and src.startswith("user")
    rejected_before_run = o.get("toolDenialKind") == "user-rejected" and bool(o.get("toolDenialBeforeRun"))
    if name in BASH_NAMES:
        # `rej`: a user-rejected result is stored without permissionDecision even in the new format
        out.append({"k": "bash", "pd": bool(pd), "rej": rejected_before_run or (user_answered and dec == "reject")})
    if name == "AskUserQuestion":
        out.append({"k": "askq", "wait_s": secs, "answered": not tr.get("is_error")})
        return out
    if (user_answered and dec in ("accept", "reject")) or rejected_before_run:
        accepted = user_answered and dec == "accept"
        asks = hooks.get(tid) or []
        if asks:
            group = "hook: " + reason_group(asks[0])
        elif not pd:
            group = REJECTED_UNKNOWN  # no hook reason is stored for a call that did not run
        elif pd.get("circuitBreaker"):
            group = "builtin: " + str(pd["circuitBreaker"])[:GROUP_CAP]
        elif use.get("dds"):
            group = "sandbox override"
        elif pd.get("reasonCode"):
            group = "builtin: " + str(pd["reasonCode"])[:GROUP_CAP]
        else:
            group = "unknown"
        out.append({"k": "prompt", "accepted": accepted, "group": group})
        return out
    hook_denied = (src == "hook" and dec == "reject") or (o.get("toolDenialKind") == "permission-rule" and "hook error" in text[:160])
    if hook_denied:
        gate, rule = deny_group(text)
        out.append({"k": "deny", "gate": gate, "rule": rule})
    return out


def print_stats(label: str, stats: Counter) -> None:
    shown = ", ".join(f"{v} {k}" for k, v in sorted(stats.items()) if v)
    if shown:
        print(f"{label}: skipped: {shown}", file=sys.stderr)


def cmd_extract(args: argparse.Namespace) -> int:
    stats: Counter = Counter()
    paths = set()
    try:
        lines = Path(args.list_file).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as e:
        print(f"extract: cannot read the path list: {e}", file=sys.stderr)
        return 1
    for raw in lines:
        p = raw.strip()
        if p.endswith(".jsonl"):
            paths.add(p)
        elif p:
            stats["list lines (not a .jsonl path)"] += 1
    out_path = Path(os.path.realpath(args.out))  # a symlinked output keeps pointing at its target
    n_files = n_events = 0
    try:
        fd, tmp = tempfile.mkstemp(dir=out_path.parent, prefix=".ask_audit-", suffix=".tmp")
    except OSError as e:
        print(f"extract: cannot write {args.out}: {e.strerror or e}", file=sys.stderr)
        return 1
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            for p in sorted(paths):
                try:
                    events = extract_file(p, args.since or "", stats)
                except FileNotFoundError:
                    stats["missing files"] += 1
                    continue
                except OSError:
                    stats["unreadable files"] += 1
                    continue
                n_files += 1
                for e in events:
                    out.write(json.dumps(e) + "\n")  # ASCII: a lone surrogate cannot break the write
                n_events += len(events)
        if n_files == 0:
            os.unlink(tmp)
            print_stats("extract", stats)
            print("extract: no transcript could be read; nothing written", file=sys.stderr)
            return 1
        try:
            os.replace(tmp, out_path)
        except OSError as e:
            print(f"extract: cannot write {args.out}: {e.strerror or e}", file=sys.stderr)
            os.unlink(tmp)
            return 1
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    print(f"extract: {n_files} transcripts, {n_events} events -> {args.out}", file=sys.stderr)
    print_stats("extract", stats)
    return 0


def slot(e: dict) -> tuple:
    """Dedupe slot: one per (kind, tool call id); an outcome kind shares its slot with the others."""
    k, i = e.get("k"), e.get("id")
    kind = "outcome" if k in ("prompt", "deny", "askq") else k
    return (kind, i if isinstance(i, str) and i else ("ts", str(e.get("ts"))))


def rank(e: dict) -> tuple[int, int]:
    """Which copy of a call to keep: a main-session copy beats a subagent copy (a fork-type subagent
    transcript can hold copies of its parent's calls), then the kind and group preference."""
    k = e.get("k")
    if k == "askq":
        kind = 4
    elif k == "prompt":
        kind = 3 if str(e.get("group")).startswith("hook:") else 2
    else:
        kind = 1 if k == "deny" else 0
    return (0 if e.get("sub") else 1, kind)


def valid_event(e: object) -> bool:
    """An event with the fields its kind needs; anything else is counted as an unparseable line."""
    if not isinstance(e, dict) or not isinstance(e.get("ts"), str):
        return False
    if not isinstance(e.get("k"), str):
        return False
    need = {"bash": (), "askq": (), "prompt": ("group",), "deny": ("gate", "rule")}.get(e["k"])
    if e["k"] == "prompt" and not isinstance(e.get("accepted"), bool):
        return False
    return need is not None and all(isinstance(e.get(f), str) for f in need)


def label(x: object) -> str:
    return str(x)[:LABEL_CAP]


def load_events(paths: list[str], since: str, stats: Counter | None = None) -> list[dict]:
    stats = Counter() if stats is None else stats
    best: dict[tuple, dict] = {}
    for p in paths:
        try:
            f = open(p, encoding="utf-8", errors="replace")
        except OSError:
            stats["unreadable files"] += 1
            continue
        stats["files read"] += 1
        try:
            with f:
                for line in f:
                    if not line.strip():
                        continue
                    try:
                        e = json.loads(line)
                    except (ValueError, RecursionError):
                        stats["unparseable lines"] += 1
                        continue
                    if not valid_event(e):
                        stats["unparseable lines"] += 1
                        continue
                    if e["ts"][:10] < since:
                        continue
                    key = slot(e)
                    if key not in best or rank(e) > rank(best[key]):
                        best[key] = e
        except OSError:
            stats["unreadable files"] += 1
    return list(best.values())


def quantile(xs: list[float], p: float) -> float | None:
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(len(xs) * p))] if xs else None


def build_report(events: list[dict]) -> dict:
    prompts: dict[str, Counter] = defaultdict(Counter)
    denials: dict[tuple, Counter] = defaultdict(Counter)
    origin: dict[str, Counter] = {"main": Counter(), "sub": Counter()}
    weeks: dict[str, Counter] = defaultdict(Counter)
    waits: list[float] = []
    dismissed = 0
    for e in events:
        who = "sub" if e.get("sub") else "main"
        k = e.get("k")
        w = weeks[week_of(e["ts"])]
        if k == "bash":
            origin[who]["bash"] += 1
            w["bash"] += 1
            if e.get("rej"):  # a rejected result says nothing about the transcript format
                origin[who]["bash_rej"] += 1
                w["bash_rej"] += 1
            elif e.get("pd"):
                origin[who]["bash_pd"] += 1
                w["bash_pd"] += 1
        elif k == "prompt":
            side = "accepted" if e.get("accepted") else "rejected"
            g = label(e["group"])
            prompts[g][side] += 1
            prompts[g][who] += 1
            origin[who][side] += 1
            w[side] += 1
        elif k == "deny":
            dk = (label(e["gate"]), label(e["rule"]))
            denials[dk]["count"] += 1
            denials[dk][who] += 1
            origin[who]["denied"] += 1
            w["denied"] += 1
        elif k == "askq":
            origin[who]["askq"] += 1
            w["askq"] += 1
            if not e.get("answered", True):
                dismissed += 1
            elif isinstance(e.get("wait_s"), (int, float)):
                waits.append(e["wait_s"])

    def den(c: Counter) -> int:
        return c["bash"] - c["bash_rej"]

    def blind(c: Counter) -> bool:
        """Fewer than half of the Bash results (rejected ones apart) carry a permissionDecision."""
        return 2 * c["bash_pd"] < den(c)

    def per_1k(c: Counter, n: int) -> float | None:
        return round(1000 * n / c["bash"], 1) if c["bash"] else None

    def rate(c: Counter) -> float | None:
        """Prompts per 1000 Bash calls; accepted is scaled up by the share of calls that carry the flag."""
        if not c["bash"] or blind(c) or (c["accepted"] and not c["bash_pd"]):
            return None
        accepted = c["accepted"] * den(c) / c["bash_pd"] if c["bash_pd"] else 0
        return round(1000 * (accepted + c["rejected"]) / c["bash"], 1)

    def pd_pct(c: Counter) -> float | None:
        return round(100 * c["bash_pd"] / den(c), 1) if den(c) > 0 else None

    total = origin["main"] + origin["sub"]
    selection_blind = blind(total)

    return {
        "prompts": [
            {"group": g, "accepted": None if selection_blind else c["accepted"], "rejected": c["rejected"],
             "main": None if selection_blind else c["main"], "sub": None if selection_blind else c["sub"]}
            for g, c in sorted(prompts.items(), key=lambda kv: (-(kv[1]["accepted"] + kv[1]["rejected"]), kv[0]))
        ],
        "askq": {
            "count": sum(origin[s]["askq"] for s in origin),
            "main": origin["main"]["askq"],
            "sub": origin["sub"]["askq"],
            "dismissed": dismissed,
            "wait_s_median": round(statistics.median(waits), 1) if waits else None,
            "wait_s_p90": quantile(waits, 0.9),
            "wait_s_total": round(sum(waits), 1),
        },
        "denials": [
            {"gate": g, "rule": r, "count": c["count"], "main": c["main"], "sub": c["sub"]}
            for (g, r), c in sorted(denials.items(), key=lambda kv: (-kv[1]["count"], kv[0]))
        ],
        "origin": {
            who: {
                "bash": c["bash"], "pd_pct": pd_pct(c), "accepted": None if blind(c) else c["accepted"],
                "rejected": c["rejected"], "denied": c["denied"], "askq": c["askq"],
                "prompts_per_1k_bash": rate(c),
                "denied_per_1k_bash": per_1k(c, c["denied"]),
            }
            for who, c in origin.items()
        },
        "weekly": [
            {"week": wk, "bash": c["bash"], "pd_pct": pd_pct(c), "accepted": None if blind(c) else c["accepted"],
             "rejected": c["rejected"], "denied": c["denied"], "askq": c["askq"]}
            for wk, c in sorted(weeks.items())
        ],
        "accepted_not_measurable": [wk for wk, c in sorted(weeks.items()) if blind(c)]
        + [who for who, c in origin.items() if blind(c)] + (["selection"] if selection_blind else []),
    }


def render_text(r: dict) -> str:
    L: list[str] = []
    na = lambda v: "n/a" if v is None else v  # noqa: E731

    def table(head: list[str], rows: list[list]) -> None:
        cells = [head] + [[str(c) for c in row] for row in rows]
        widths = [max(len(row[i]) for row in cells) for i in range(len(head))]
        for i, row in enumerate(cells):
            L.append("  ".join(c.ljust(widths[j]) if j == 0 else c.rjust(widths[j]) for j, c in enumerate(row)))
            if i == 0:
                L.append("  ".join("-" * w for w in widths))
        L.append("")

    blind_all = "selection" in r["accepted_not_measurable"]
    L.append("Permission prompts the user answered, by trigger")
    table(["trigger", "accepted", "rejected", "main", "sub"],
          [[p["group"], na(p["accepted"]), p["rejected"], na(p["main"]), na(p["sub"])] for p in r["prompts"]]
          + [["TOTAL", *(["n/a"] if blind_all else [sum(p["accepted"] for p in r["prompts"])]),
              sum(p["rejected"] for p in r["prompts"]),
              *(["n/a", "n/a"] if blind_all else [sum(p["main"] for p in r["prompts"]), sum(p["sub"] for p in r["prompts"])])]])
    q = r["askq"]
    L.append("Rejected prompts have no hook reason in the transcript (it is stored only for calls that ran), so they")
    L.append(f"are grouped as '{REJECTED_UNKNOWN}': the rejected column of the other rows understates rejections.")
    L.append("")
    L.append(f"AskUserQuestion: {q['count']} (main {q['main']}, sub {q['sub']}), {q['dismissed']} dismissed; "
             f"seconds to answer, answered only: median {na(q['wait_s_median'])}, p90 {na(q['wait_s_p90'])}, total {q['wait_s_total']}")
    L.append("")
    L.append("Calls a hook denied, by gate and rule")
    table(["gate", "rule", "count", "main", "sub"], [[d["gate"], d["rule"], d["count"], d["main"], d["sub"]] for d in r["denials"]])
    L.append("Main session vs subagent")
    pct = lambda v: "n/a" if v is None else f"{v}%"  # noqa: E731
    table(["origin", "bash", "pd%", "accepted", "rejected", "denied", "askq", "prompts/1k bash", "denied/1k bash"],
          [[w, o["bash"], pct(o["pd_pct"]), na(o["accepted"]), o["rejected"], o["denied"], o["askq"], na(o["prompts_per_1k_bash"]), na(o["denied_per_1k_bash"])]
           for w, o in r["origin"].items()])
    L.append("Per week (Monday, UTC)")
    table(["week", "bash", "pd%", "accepted", "rejected", "denied", "askq"],
          [[w["week"], w["bash"], pct(w["pd_pct"]), na(w["accepted"]), w["rejected"], w["denied"], w["askq"]] for w in r["weekly"]])
    if r["accepted_not_measurable"]:
        L.append(NOT_MEASURABLE + " " + ", ".join(r["accepted_not_measurable"]))
    return "\n".join(L).rstrip() + "\n"


NOT_MEASURABLE = ("n/a: fewer than half of the Bash results (rejected ones apart) carry a permissionDecision (old format), "
                  "so accepted prompts are not measurable for:")


def cmd_report(args: argparse.Namespace) -> int:
    stats: Counter = Counter()
    events = load_events(args.events, args.since or "", stats)
    files_read = stats.pop("files read", 0)
    print_stats("report", stats)
    if not files_read:
        print("report: no events file could be read", file=sys.stderr)
        return 1
    rep = build_report(events)
    if rep["accepted_not_measurable"]:
        print("report: " + NOT_MEASURABLE + " " + ", ".join(rep["accepted_not_measurable"]), file=sys.stderr)
    text = json.dumps(rep, ensure_ascii=False, indent=2) + "\n" if args.format == "json" else render_text(rep)
    sys.stdout.write(text.encode("utf-8", "replace").decode("utf-8"))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest="cmd", required=True)
    ex = sp.add_parser("extract", help="read transcripts, write events")
    ex.add_argument("list_file", help="file with one transcript path per line")
    ex.add_argument("out", help="events file to write (JSON lines)")
    ex.add_argument("--since", default=None, type=parse_date, help="keep records on or after this UTC date (YYYY-MM-DD)")
    ex.set_defaults(fn=cmd_extract)
    rp = sp.add_parser("report", help="merge event files and print the tables")
    rp.add_argument("events", nargs="+", help="events files from `extract`, one or more machines")
    rp.add_argument("--since", default=None, type=parse_date, help="only events on or after this UTC date (YYYY-MM-DD)")
    rp.add_argument("--format", choices=("text", "json"), default="text")
    rp.set_defaults(fn=cmd_report)
    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
