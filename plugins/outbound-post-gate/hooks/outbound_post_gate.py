"""對外貼文把關（PreToolUse: Bash）。

`gh` 指令要在「使用者自己的 owner 以外」的 repository 貼出文字（issue、PR、review、release notes、
gist、`gh api` 寫入），而那段文字含使用者設定檔列出的私有字樣，就回 ask；目標確定是外部而文字在
執行前讀不到，就 deny 並要求改成讀得到的寫法。
私有字樣與自己的 owner 只來自使用者的設定檔（見 plugin 目錄的 terms.example.toml）；沒有設定檔時
本 hook 什麼都不做。

0. Threat model：
- 防漂移的提示型偏嚴 gate：防誠實但健忘的 agent 在上游 issue／PR 裡順手寫出公司名、內部 repo 名。
  ask 之後由使用者決定；不 deny。
- 字串比對型：不承諾完整語意，只認常見入口（指令位置上的 `gh issue|pr|release|gist|api`）。
  它也會攔到貼文內文裡「談論」私有字樣的文字，這正是要攔的東西；指令其他子句（例如 `cd` 的路徑）
  出現字樣不算，但指令含 heredoc 或解析不了時會改掃整段指令。heredoc 內文、測試 payload、文件段落
  裡若有一行長得像 gh 貼文指令，也會被當成指令；遇到這種情況，內容改走 Write／Edit 落檔。
- 明文不承諾：
  1. 不看 `gh` 以外的出口：`git push` 的 commit message、`curl` 打 GitHub API、GitHub MCP 工具、
     script 裡面再呼叫的 `gh`（hook 只看得到 `bash script.sh` 這一行）。
  2. 只用本機資訊判斷目標：`-R/--repo`、指令裡的 GitHub URL、`gh api` 的路徑、cwd 的 git remote。
     fork 的 clone 若沒有設 upstream remote，`gh pr create` 會經網路解析到上游，本 hook 看不到，
     會當成自己的 repo 放行。
  3. 不防主動規避：把字樣拆開、編碼、改寫設定檔或建立停用 sentinel 都擋不住（sentinel 路徑由
     agent-guard 對寫入 ask；設定檔不在它的保護範圍）。
- 判不出來時的方向（提示型偏嚴）：
  - payload 壞掉、不是 Bash、沒有 `gh`、內部例外 → 放行。
  - 設定檔不存在 → 放行（尚未啟用）。設定檔存在但讀不懂 → 對 gh 貼文 ask，讓使用者看見它壞了。
  - 目標確定是外部（或 gist），且內文讀不到（stdin、`--fill`、標題或內文裡未展開的變數或命令替換、
    讀不到的檔案）→ deny，訊息要 agent 改成讀得到的寫法重送；不問使用者。回放 2026-11-24 起一個月的
    真實 gh 指令時，這一格若用 ask 會問 59 次而字樣命中 0 次，所以改成由 agent 自己重寫。
  - 目標判不出來：有字樣 → ask；讀不到或沒有字樣 → 放行。
  - `gh api graphql` 不看：mutation 的目標是 node id，從指令判不出 owner。
- Codex 沒有 ask：runner 在提示型 gate 下會讓 ask 通過，所以字樣命中在 Codex 不會攔；deny 照常生效。

1. Surface 四分表：
| 類別 | 範圍 |
|---|---|
| Locked | 本檔與產生的 hooks.json、_kura_run.py（kura plugin 安裝目錄） |
| Editable | 貼文草稿、`--body-file` 指到的檔案、一般原始碼 |
| Append-only | <state>/outbound-post-gate.jsonl（每次 ask／deny 一列：時間、session、目標、原因、字樣數；不記內文） |
| Human-controlled | 設定檔 ${XDG_CONFIG_HOME:-~/.config}/outbound-post-gate/terms.toml、<state>/outbound-post-gate.disabled、env OUTBOUND_POST_GATE_DISABLE=1、plugin 的安裝與啟用 |

<state> 預設 ~/.local/state/agent-hooks，OUTBOUND_POST_GATE_STATE_DIR 可改（測試用）；
OUTBOUND_POST_GATE_CONFIG 可改設定檔路徑（測試用）。

Locked 面三路徑：bootstrap＝使用者從 kura marketplace 安裝並啟用，再建立設定檔；update＝PR 提交到
kura 後由使用者更新 plugin；recovery＝sentinel、env，或停用 plugin。每次 ask 與 deny 都寫 audit log。

4. 繞行場景表：
1. 內文改走 `--body-file`、heredoc 或 `-F body=@file` → 檔案內容與 heredoc 內文一併比對；路徑或內文
   用同一個指令先前以字面值指派的變數（`D=/abs/dir`、`B='text'`）時先代入再讀。
2. 內文用 `$(cat x)`、`$VAR`、stdin 或 `--fill` 帶入，讓字樣不出現在指令裡 → 目標確定不是自己的
   owner 時視為讀不到，deny 並要求改用 `--body-file`。
3. 不寫 `-R`，靠 cwd 決定目標 → 讀 cwd 的 git remote；任何一個 remote 的 owner 不在清單就算外部。
4. 用 `gh api -X POST repos/<owner>/<repo>/issues` 或 `gh gist create` 代替 `gh issue create` →
   `gh api` 的寫入方法與 gist 都算貼文；gist 一律當外部。
5. 把 `gh` 藏在 `bash -c '…'`、`eval`、script 檔或另一個工具裡 → 不承諾（第 1 條）；`bash -c` 的字串
   因為整段解析不了而退回整段比對時仍可能命中。
"""

from __future__ import annotations

import json
import os
import re
import shlex
import stat
import subprocess
import sys
import time
import tomllib
from pathlib import Path

MAX_FILE = 512 * 1024
MIN_TERM = 3
GIT_SECONDS = 2.0
OPERATORS = frozenset({";", ";;", "&", "&&", "|", "||", "|&", "(", ")"})
WRAPPERS = frozenset({"command", "builtin", "env", "exec", "time", "nohup"})
ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
POSTS = {
    "issue": frozenset({"create", "comment", "edit", "close", "reopen"}),
    "pr": frozenset({"create", "comment", "edit", "review", "close", "merge"}),
    "release": frozenset({"create", "edit"}),
    "gist": frozenset({"create", "edit"}),
}
TEXT_VALUE_FLAGS = frozenset({"-t", "--title", "-b", "--body", "-n", "--notes", "-c", "--comment", "-d", "--desc"})
FILE_FLAGS = frozenset({"-F", "--body-file", "--notes-file"})
FILL_FLAGS = frozenset({"-f", "--fill", "--fill-first", "--fill-verbose"})
API_FIELD_FLAGS = frozenset({"-f", "--raw-field", "-F", "--field"})
API_VALUE_FLAGS = API_FIELD_FLAGS | frozenset(
    {"-X", "--method", "-H", "--header", "--input", "-q", "--jq", "-t", "--template", "--hostname", "--cache", "-p", "--preview"}
)
GIST_VALUE_FLAGS = frozenset({"-d", "--desc", "-f", "--filename", "-a", "--add", "-r", "--remove"})
WRITE_METHODS = frozenset({"POST", "PATCH", "PUT"})
GITHUB_REPO = re.compile(r"github\.com[:/]+([A-Za-z0-9][A-Za-z0-9-]*)/([A-Za-z0-9._-]+)", re.I)
THREAD_URL = re.compile(r"https?://(?:www\.)?github\.com/([A-Za-z0-9][A-Za-z0-9-]*)/[A-Za-z0-9._-]+/(?:issues|pull|discussions|releases)\b", re.I)
EXPANSION = re.compile(r"\$(?:[A-Za-z_{(]|$)")
FALLBACK_GH = re.compile(r"(?:^|[\s;&|(])gh\s+(issue|pr|release|gist|api)\b")
FALLBACK_REPO = re.compile(r"(?:\s-R|\s--repo)[\s=]+(?:[A-Za-z0-9.-]+/)?([A-Za-z0-9][A-Za-z0-9-]*)/[A-Za-z0-9._-]+(?=\s|$)")
PLACEHOLDER = re.compile(r"^[{:]")
LITERAL_ASSIGNMENT = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)=([^$`]*)\Z", re.S)
VARIABLE = re.compile(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))")


def state_dir() -> Path:
    return Path(os.environ.get("OUTBOUND_POST_GATE_STATE_DIR") or os.path.expanduser("~/.local/state/agent-hooks"))


def disabled() -> bool:
    return os.environ.get("OUTBOUND_POST_GATE_DISABLE") == "1" or (state_dir() / "outbound-post-gate.disabled").exists()


def config_path() -> Path:
    override = os.environ.get("OUTBOUND_POST_GATE_CONFIG")
    if override:
        return Path(override)
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    return Path(base) / "outbound-post-gate" / "terms.toml"


def load_config():
    """None when there is no config file, "invalid" when it cannot be used, else (owners, terms)."""
    path = config_path()
    try:
        with open(path, "rb") as handle:
            data = tomllib.load(handle)
    except FileNotFoundError:
        return None
    except (OSError, tomllib.TOMLDecodeError):
        return "invalid"
    owners, terms = data.get("own_owners", []), data.get("private_terms", [])
    if not isinstance(owners, list) or not isinstance(terms, list):
        return "invalid"
    if not all(isinstance(x, str) for x in owners + terms):
        return "invalid"
    return (
        frozenset(o.strip().lower() for o in owners if o.strip()),
        tuple(sorted({t.strip().lower() for t in terms if len(t.strip()) >= MIN_TERM})),
    )


def split_lines(command: str) -> str:
    """The command with every newline outside quotes turned into `;`. ValueError when a quote stays open."""
    out, quote, i = [], "", 0
    while i < len(command):
        c = command[i]
        if quote == "'":
            quote = "" if c == "'" else quote
        elif c == "\\" and i + 1 < len(command):
            out.append(c + command[i + 1])
            i += 2
            continue
        elif quote == '"':
            quote = "" if c == '"' else quote
        elif c in "'\"":
            quote = c
        elif c == "\n":
            out.append(" ; ")
            i += 1
            continue
        out.append(c)
        i += 1
    if quote:
        raise ValueError("unbalanced quote")
    return "".join(out)


def clauses(command: str) -> list[list[str]]:
    lexer = shlex.shlex(split_lines(command), posix=True, punctuation_chars=";&|()")
    lexer.whitespace_split = True
    lexer.commenters = ""
    out: list[list[str]] = [[]]
    for token in lexer:
        if token in OPERATORS or (token and set(token) <= set(";&|()")):
            out.append([])
        else:
            out[-1].append(token)
    return [c for c in out if c]


def gh_argv(clause: list[str]) -> list[str] | None:
    """The words after `gh` when the clause runs gh, past env assignments and simple wrappers."""
    i = 0
    while i < len(clause):
        word = clause[i]
        if ASSIGNMENT.match(word) or word in WRAPPERS or (i and clause[i - 1] == "env" and word.startswith("-")):
            i += 1
            continue
        break
    if i < len(clause) and os.path.basename(clause[i]) == "gh":
        return clause[i + 1 :]
    return None


def flag_values(argv: list[str], names: frozenset[str]) -> list[str]:
    """Values of the named flags, written as `--flag value`, `--flag=value` or `-Rvalue`."""
    values = []
    for i, word in enumerate(argv):
        if word in names and i + 1 < len(argv):
            values.append(argv[i + 1])
            continue
        for name in names:
            if name.startswith("--") and word.startswith(name + "="):
                values.append(word[len(name) + 1 :])
            elif len(name) == 2 and word.startswith(name) and len(word) > 2 and not word.startswith("--"):
                values.append(word[2:].lstrip("="))
    return values


def positionals(argv: list[str], value_flags: frozenset[str] = frozenset()) -> list[str]:
    """Words that are neither flags nor the value that follows one of value_flags."""
    out, skip = [], False
    for word in argv:
        if skip:
            skip = False
        elif word in value_flags:
            skip = True
        elif not word.startswith("-"):
            out.append(word)
    return out


def remote_owners(cwd: str | None) -> set[str]:
    if not cwd or not os.path.isdir(cwd):
        return set()
    try:
        run = subprocess.run(
            ["git", "-C", cwd, "remote", "-v"],
            capture_output=True,
            text=True,
            timeout=GIT_SECONDS,
            check=False,
            env={**os.environ, "GIT_OPTIONAL_LOCKS": "0"},
        )
    except (OSError, subprocess.SubprocessError):
        return set()
    return {m.group(1).lower() for m in GITHUB_REPO.finditer(run.stdout or "")}


def read_text(path: str, cwd: str | None) -> str | None:
    """Text of a small regular file, or None when it cannot be read before the command runs."""
    full = path if os.path.isabs(path) else os.path.join(cwd or "", path)
    try:
        info = os.stat(full)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_FILE:
            return None
        with open(full, "rb") as handle:
            return handle.read(MAX_FILE + 1).decode("utf-8", "replace")
    except OSError:
        return None


class Post:
    """One gh call that publishes text: where it goes, what can be read of it, why it cannot."""

    def __init__(self) -> None:
        self.owners: set[str] = set()
        self.where = ""
        self.gist = False
        self.cwd_target = True
        self.text: list[str] = []
        self.unreadable: list[str] = []


def expand(text: str, assigned: dict[str, str]) -> str:
    """text with `$NAME` and `${NAME}` replaced for names the same command set to a literal."""
    return VARIABLE.sub(lambda m: assigned.get(m.group(1) or m.group(2), m.group(0)), text)


def parse_gh(argv: list[str], command: str, cwd: str | None, assigned: dict[str, str]) -> Post | None:
    words = positionals(argv)
    if not words or words[0] not in ("issue", "pr", "release", "gist", "api"):
        return None
    group = words[0]
    post = Post()
    has_heredoc = "<<" in command
    files: list[str] = []
    values: list[str] = []

    if group == "api":
        fields = flag_values(argv, API_FIELD_FLAGS)
        inputs = flag_values(argv, frozenset({"--input"}))
        methods = flag_values(argv, frozenset({"-X", "--method"}))
        method = (methods[-1] if methods else ("POST" if fields or inputs else "GET")).upper()
        endpoint = (positionals(argv, API_VALUE_FLAGS)[1:] or [""])[0]
        if endpoint.rstrip("/").endswith("graphql") or method not in WRITE_METHODS:
            return None
        else:
            path = endpoint.split("github.com/", 1)[-1].lstrip("/")
            parts = path.split("/")
            if parts[0] == "gists":
                post.gist, post.cwd_target, post.where = True, False, "gist"
            elif parts[0] in ("repos", "orgs") and len(parts) > 1 and not PLACEHOLDER.match(parts[1]):
                post.owners, post.cwd_target = {parts[1].lower()}, False
                post.where = "/".join(parts[1:3]) if parts[0] == "repos" else parts[1]
            elif parts[0] != "repos":
                post.cwd_target = False
                post.where = endpoint or "gh api"
        for value in fields:
            content = value.split("=", 1)[1] if "=" in value else ""
            if content.startswith("@"):
                files.append(content[1:])
            else:
                values.append(content)
        files += inputs
    else:
        if len(words) < 2 or words[1] not in POSTS[group]:
            return None
        if "-w" in argv or "--web" in argv:
            return None
        sub = words[1]
        if group == "gist":
            post.gist, post.cwd_target, post.where = True, False, "gist"
            if sub == "create":
                files += positionals(argv, GIST_VALUE_FLAGS)[2:]
        else:
            files += flag_values(argv, FILE_FLAGS)
        values += flag_values(argv, TEXT_VALUE_FLAGS)
        if group == "pr" and sub == "create" and any(w in FILL_FLAGS for w in argv):
            post.unreadable.append("--fill 取自 commit message")
        repos = flag_values(argv, frozenset({"-R", "--repo"}))
        if repos:
            post.cwd_target = False
            value = repos[-1]
            parts = value.split("/")
            if len(parts) not in (2, 3) or EXPANSION.search(parts[-2]) or not parts[-2]:
                post.where = value
            else:
                post.owners, post.where = {parts[-2].lower()}, value
        else:
            for i, word in enumerate(argv):
                found = THREAD_URL.match(word)
                if found and (i == 0 or argv[i - 1] not in TEXT_VALUE_FLAGS):
                    post.owners, post.where, post.cwd_target = {found.group(1).lower()}, word, False
                    break

    if post.cwd_target:
        post.owners = remote_owners(cwd)
        post.where = "cwd 的 repository（" + ("、".join(sorted(post.owners)) or "讀不到 remote") + "）"

    post.text.append(" ".join(argv))
    if has_heredoc:
        post.text.append(command)
    for name in files:
        if name == "-":
            if not has_heredoc:
                post.unreadable.append("內文來自 stdin")
            continue
        content = read_text(os.path.expanduser(os.path.expandvars(expand(name, assigned))), cwd)
        if content is not None:
            post.text.append(content)
        elif not (has_heredoc and written_here(name, command)):
            post.unreadable.append(f"讀不到 {name}")
    values = [expand(v, assigned) for v in values]
    post.text.extend(values)
    if any(EXPANSION.search(v) for v in values):
        post.unreadable.append("標題或內文含未展開的變數或命令替換")
    return post


def written_here(name: str, command: str) -> bool:
    """True when the same command redirects into this file: its text is then in the heredoc the
    whole-command search already covers."""
    return bool(re.search(r">\s*[\"']?" + re.escape(name) + r"[\"']?(?:\s|$)", command))


def find_posts(command: str, cwd: str | None) -> list[Post]:
    try:
        parsed = clauses(command)
    except ValueError:
        found = FALLBACK_GH.search(command)
        if not found:
            return []
        post = Post()
        post.cwd_target = False
        named = FALLBACK_REPO.search(command)
        owner = GITHUB_REPO.search(command)
        if named:
            post.owners = {named.group(1).lower()}
        elif owner:
            post.owners = {owner.group(1).lower()}
        post.where = "解析不了的指令（" + found.group(0).strip() + "）"
        post.text.append(command)
        return [post]
    posts = []
    assigned: dict[str, str] = {}
    for clause in parsed:
        literals = [LITERAL_ASSIGNMENT.match(word) for word in clause]
        if all(literals):
            # `NAME=literal` on its own: later clauses may name a body file or text through it.
            assigned.update((m.group(1), m.group(2)) for m in literals)
            continue
        argv = gh_argv(clause)
        if argv is None:
            continue
        post = parse_gh(argv, command, cwd, assigned)
        if post is not None:
            posts.append(post)
    return posts


def answer(decision: str, reason: str) -> dict:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
            "permissionDecisionReason": reason,
        }
    }


def audit(event: dict) -> None:
    path = state_dir() / "outbound-post-gate.jsonl"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    except OSError:
        return
    try:
        info = os.fstat(fd)
        if stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
            row = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), **event}
            os.write(fd, (json.dumps(row, ensure_ascii=False) + "\n").encode())
    finally:
        os.close(fd)


def decide(payload: dict) -> dict | None:
    if payload.get("tool_name") != "Bash":
        return None
    tool_input = payload.get("tool_input")
    command = tool_input.get("command") if isinstance(tool_input, dict) else None
    if not isinstance(command, str) or "gh" not in command:
        return None
    config = load_config()
    if config is None:
        return None
    cwd = payload.get("cwd") if isinstance(payload.get("cwd"), str) else None
    posts = find_posts(command, cwd)
    if not posts:
        return None
    session = payload.get("session_id")
    if config == "invalid":
        audit({"session": session, "reason": "config"})
        return answer(
            "ask",
            "[outbound-post-gate] 設定檔 " + str(config_path()) + " 讀不懂（要有字串陣列 own_owners 與 "
            "private_terms），無法檢查這則 gh 貼文。請使用者修好設定檔，或確認後照貼。"
        )
    own, terms = config
    if not terms:
        return None
    for post in posts:
        outside = sorted(o for o in post.owners if o not in own)
        if post.owners and not outside and not post.gist:
            continue
        haystack = "\n".join(post.text).lower()
        hits = [t for t in terms if t in haystack]
        known = bool(outside) or post.gist
        if hits:
            audit({"session": session, "target": post.where, "reason": "terms", "matched": len(hits)})
            return answer(
                "ask",
                "[outbound-post-gate] 這個 gh 指令會在 " + post.where + "（"
                + ("不是你自己的 owner" if known else "判不出是不是你自己的 owner") + "）貼出文字，"
                "內容含私有字樣：" + "、".join(hits) + "。先把草稿給使用者看並拿掉這些字樣；"
                "使用者確認要照貼才同意。若這只是文件或測試資料提到該指令，內容改走 Write／Edit 落檔。",
            )
        if post.unreadable and known:
            audit({"session": session, "target": post.where, "reason": "unreadable"})
            return answer(
                "deny",
                "[outbound-post-gate] 這個 gh 指令要在 " + post.where + "（不是你自己的 owner）貼出文字，"
                "但內文在執行前讀不到（" + "；".join(post.unreadable) + "），無法檢查私有字樣。原指令沒有執行。"
                "改成讀得到的寫法再送一次：先用 Write 工具或另一個指令把內文寫成檔案，再以 "
                "`--body-file <絕對路徑>` 傳入；標題與內文不要用 `$VAR`、`$(…)` 或 stdin，"
                "`gh pr create` 不要用 `--fill`。",
            )
    return None


def main() -> int:
    if disabled():
        return 0
    try:
        payload = json.load(sys.stdin)
    except (ValueError, OSError):
        return 0
    try:
        out = decide(payload) if isinstance(payload, dict) else None
    except Exception:  # noqa: BLE001 - 提示型偏嚴：內部錯誤放行，不擋掉所有 Bash 呼叫
        return 0
    if out:
        print(json.dumps(out, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
