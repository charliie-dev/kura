"""對外貼文把關（PreToolUse: Bash）。

`gh` 指令要在「使用者自己的 owner 以外」的 repository 貼出文字（issue、PR、review、discussion、release notes、
gist、`gh api` 寫入），而那段文字含使用者設定檔列出的私有字樣，就回 ask；目標確定是外部而文字在
執行前讀不到，就 deny 並要求改成讀得到的寫法。
私有字樣與自己的 owner 只來自使用者的設定檔（見 plugin 目錄的 terms.example.toml）；沒有設定檔時
本 hook 什麼都不做。

0. Threat model：
- 防漂移的提示型偏嚴 gate：防誠實但健忘的 agent 在上游 issue／PR 裡順手寫出公司名、內部 repo 名。
  字樣命中時 ask，由使用者決定；讀不到內文時 deny，由 agent 改寫重送。
- 用 tree-sitter-bash 解析指令（與 bashka、agent-guard 同一份 pydeps），讀出每個 `gh` 指令的引數、
  引號種類、heredoc 內文、同一個指令裡的 `cd` 與字面變數指派。仍只認常見入口，不承諾完整的 shell
  語意：使用者自訂的別名、函式呼叫、`eval`、`bash -c '…'`、`xargs gh`、script 檔裡的 `gh` 都看
  不到；合併寫的短旗標（`-ab`、`-df`）不拆開看；迴圈只照原始碼順序看一遍。if／case／迴圈的本體
  與 `||` 右側可能沒執行，裡面指派的變數、寫入的檔案與 `cd`，離開後一律當成不知道；`a && b`
  當成依序執行。
- 只比對貼文自己的文字（gh 的引數、餵給它的 heredoc 或 here-string、它指到的檔案）；同一個指令其他
  子句出現字樣不算，body 檔的路徑也不算（gist 的檔名會公開，照樣比對）。解析失敗時退回整段指令
  比對，這時文件或測試資料裡一行長得像 gh 貼文的文字也會被當成指令；遇到這種情況，內容改走
  Write／Edit 落檔。
- 明文不承諾：
  1. 不看 `gh` 以外的出口：`git push` 的 commit message、`curl` 打 GitHub API、GitHub MCP 工具。
     `gh release` 上傳的 asset 檔案也不讀。其他會送出文字的 gh 子指令（`gh repo edit --description`、
     `gh label create`、`gh project item-create`、`gh workflow run -f`、`gh issue artifact`、
     `gh gist rename` 等）也不看。
  2. 只用本機資訊判斷目標：當引數給的 issue／PR URL、`-R/--repo`、`GH_REPO`（同一個指令裡的前置指派或
     `export`，或 hook 自己的環境變數）、`gh api` 的路徑、執行時工作目錄（payload 的 cwd 加上指令裡
     的字面 `cd`）的 git remote。先前的 Bash 呼叫 export 的 `GH_REPO` 看不到。fork 的 clone 若沒有
     設 upstream remote，`gh pr create` 會經網路解析到上游，本 hook 會當成自己的 repo 放行。
  3. `gh api graphql` 不看：mutation 的目標是 node id，從指令判不出 owner。
  4. 同一個指令裡寫出的檔案只追蹤重導向（`>`、`>>`）與 `tee`；`cp`、`mv`、`sed -i` 或其他程式寫的
     檔案不追蹤，比對到的是磁碟上執行前的內容。
  5. `$HOME`、`$TMPDIR`、`$PWD` 以 hook 自己的環境與工作目錄代入。指令若在 `$TMPDIR` 不同的
     sandbox 裡執行，`"$TMPDIR/…"` 的檔案會讀不到，或讀到另一個目錄的同名檔；路徑寫絕對路徑就沒有
     這個問題。
  6. 不防主動規避：把字樣拆開、編碼、改寫設定檔或建立停用 sentinel 都擋不住（sentinel 路徑由
     agent-guard 對寫入 ask；設定檔不在它的保護範圍）。
- 判不出來時的方向（提示型偏嚴）：
  - payload 壞掉、不是 Bash、沒有 `gh`、內部例外 → 放行。
  - pydeps 還沒安裝 → runner 在提示型 gate 下不啟動本檔，等於沒有生效（README 寫了安裝指令）。
  - 設定檔不存在 → 放行（尚未啟用）。設定檔存在但讀不懂、缺 key 或有不認得的 key → 對 gh 貼文
    ask，讓使用者看見它壞了。
  - 目標確定是外部（或 gist），且內文讀不到（stdin 來自查不出內容的 pipe、`--fill`、
    `--notes-from-tag`、標題或內文裡查不出值的變數或命令替換、讀不到或同一個指令才產生的檔案）
    → deny，訊息要 agent 改成讀得到的寫法重送；不問使用者。回放 2026-11-24 起一個月的真實 gh 指令
    時，這一格若用 ask 會問 59 次而字樣命中 0 次，所以改成由 agent 自己重寫。
  - 目標判不出來（變數、判不出的工作目錄；沒寫 `-R` 而 issue／PR 引數整個是變數，或是 owner 為變數的
    URL）：有字樣 → ask；讀不到或沒有字樣 → 放行。
  - `gh api` 的方法判不出來（`-X "$M"`）而帶有欄位或 `--input` → 當成寫入。`gh api` 的每個欄位都算
    內文，所以 `-f commit_id="$(git rev-parse HEAD)"` 這種值也算讀不到。
  - 語法樹讀不了 heredoc 那一行（`<<'EOF' 2>&1 | tail`、`<<'EOF'; next`），或 heredoc 結尾和 shell
    認定的不同（內文有縮排的結束符之類）→ 先改寫成語意相同、讀得懂的形狀再解析；仍不行才算解析失敗，
    整段比對。這時所有目標線索都是自己的 owner 才放行；沒有線索又有 `cd` 時算判不出來。
  - 語法樹把下一行併進前一行的指令（三段以上的 pipeline 之後、反斜線開頭的行）→ 先在行尾補 `;` 再解析
    （lib/shell_text.py，與 bashka、agent-guard 同一份）。
  - 一個指令有多則貼文時整體判決：任何一則是外部且讀不到 → deny（先改成讀得到，字樣之後才問）；
    否則把每一則命中的目標與字樣列在同一個 ask。
- Codex 沒有 ask：runner 在提示型 gate 下會讓 ask 通過，所以字樣命中在 Codex 不會攔；deny 照常生效。

1. Surface 四分表：
| 類別 | 範圍 |
|---|---|
| Locked | 本檔與產生的 hooks.json、_kura_run.py、pydeps.txt（kura plugin 安裝目錄） |
| Editable | 貼文草稿、`--body-file` 指到的檔案、一般原始碼 |
| Append-only | <state>/outbound-post-gate.jsonl（每次 ask／deny 一列：時間、session、目標、原因、字樣數；不記內文） |
| Human-controlled | 設定檔 ${XDG_CONFIG_HOME:-~/.config}/outbound-post-gate/terms.toml、<state>/outbound-post-gate.disabled、env OUTBOUND_POST_GATE_DISABLE=1、plugin 的安裝與啟用、pydeps 的安裝 |

<state> 預設 ~/.local/state/agent-hooks，OUTBOUND_POST_GATE_STATE_DIR 可改（測試用）；
OUTBOUND_POST_GATE_CONFIG 可改設定檔路徑（測試用）。

Locked 面三路徑：bootstrap＝使用者從 kura marketplace 安裝並啟用、執行一次 `--setup-pydeps`，再建立
設定檔；update＝PR 提交到 kura 後由使用者更新 plugin；recovery＝sentinel、env，或停用 plugin。
每次 ask 與 deny 都寫 audit log。

4. 繞行場景表：
1. 內文改走 `--body-file`、heredoc、here-string 或 `-F body=@file` → 檔案內容與 heredoc 內文一併
   比對；`"$(cat <<'EOF' … EOF)"`、`"$(cat file)"`、`cat file | gh … -F -` 讀它的 heredoc 或檔案；
   路徑或內文用同一個指令先前以字面值指派的變數時先代入再讀。
2. 內文用查不出值的 `$VAR`、`$(…)`、反引號、`"$@"` 或陣列、pipe 的 stdin 或 `--fill` 帶入 → 目標確定不是自己的
   owner 時視為讀不到，deny。同一個指令先寫入再貼出的檔案，除非內容是由 heredoc 或讀得到的檔案經
   `cat`／`tee` 寫入，也算讀不到，不拿磁碟上的舊內容代替。
3. 不寫 `-R`，靠工作目錄決定目標，或先 `cd` 到別的 repository → 追蹤字面 `cd`，讀那個目錄的 git
   remote；任何一個 remote 的 owner 不在清單就算外部；`cd` 的參數不是字面值時目標算判不出來。
4. 用 `gh api -X POST repos/<owner>/<repo>/issues`、`gh gist create`、`GH_REPO=… gh …` 代替
   `gh issue create -R …` → 都算貼文；gist 一律當外部。
5. 把 `gh` 放進 `for`／`if`／`$(…)`／subshell → 語法樹裡的每個指令都看。放進 `bash -c '…'`、`eval`、
   `xargs` 或 script 檔 → 不承諾（threat model）。
"""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import sys
import time
import tomllib
from pathlib import Path

# runner 以 -I 啟動 Python，sys.path 沒有這個檔案所在的目錄。
sys.path.append(os.path.dirname(os.path.realpath(__file__)))
# 不在 plugin 目錄裡留下 __pycache__。
sys.dont_write_bytecode, _kept = True, sys.dont_write_bytecode
from _kura_shell import readable as as_the_shell_reads  # noqa: E402

sys.dont_write_bytecode = _kept

MAX_FILE = 512 * 1024
MAX_COMMAND = 2 * 1024 * 1024
MIN_TERM = 3
GIT_SECONDS = 2.0
# A piece of a word whose value cannot be known before the command runs is written "\x00<label>\x01".
# UNKNOWN has no label; an unset or command-assigned variable carries its name, so that two uses of
# "$body" are seen to name the same file even though the path itself is not known.
UNKNOWN = "\x00\x01"
UNKNOWN_PIECE = re.compile("\x00[^\x01]*\x01")
CHANGING_VARIABLES = frozenset({"RANDOM", "SRANDOM", "SECONDS", "EPOCHSECONDS", "EPOCHREALTIME", "LINENO", "BASHPID"})
# "$@", "$*", "${args[@]}": any number of words, flags among them.
SPLAT = "\x00@\x01"
SPLAT_EXPANSION = re.compile(r"\$\{(?:[A-Za-z_][A-Za-z0-9_]*\[[@*]\]|[@*])\}\Z")
# Kept out of messages and the audit log: a target or file name is text the command supplies.
CONTROL_BIDI = re.compile("[\x00-\x1f\x7f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")
WRAPPERS = frozenset({"command", "builtin", "exec", "time", "nohup"})
ENV_VALUE_FLAGS = frozenset({"-u", "--unset", "-C", "--chdir", "-S", "--split-string"})
TIMEOUT_VALUE_FLAGS = frozenset({"-k", "--kill-after", "-s", "--signal"})
ASSIGNMENT = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)=(.*)\Z", re.S)
CONFIG_KEYS = frozenset({"own_owners", "private_terms"})

REPO_FLAGS = frozenset({"-R", "--repo"})
POSTS = {
    "issue": frozenset({"create", "comment", "edit", "close", "reopen"}),
    "pr": frozenset({"create", "comment", "edit", "review", "close", "reopen", "merge", "revert"}),
    "discussion": frozenset({"create", "comment", "edit"}),
    "release": frozenset({"create", "edit"}),
    "gist": frozenset({"create", "edit"}),
}
TITLE = frozenset({"-t", "--title"})
TITLE_BODY = frozenset({"-t", "--title", "-b", "--body"})
BODY = frozenset({"-b", "--body"})
COMMENT = frozenset({"-c", "--comment"})
NOTES = frozenset({"-t", "--title", "-n", "--notes"})
TEXT_FLAGS = {
    ("issue", "create"): TITLE_BODY,
    ("issue", "comment"): BODY,
    ("issue", "edit"): TITLE_BODY,
    ("issue", "close"): COMMENT,
    ("issue", "reopen"): COMMENT,
    ("pr", "create"): TITLE_BODY,
    ("pr", "comment"): BODY,
    ("pr", "edit"): TITLE_BODY,
    ("pr", "review"): BODY,
    ("pr", "close"): COMMENT,
    ("pr", "reopen"): COMMENT,
    ("pr", "merge"): frozenset({"-b", "--body", "-t", "--subject"}),
    ("pr", "revert"): TITLE_BODY,
    ("discussion", "create"): TITLE_BODY,
    ("discussion", "comment"): BODY,
    ("discussion", "edit"): TITLE_BODY,
    ("release", "create"): NOTES,
    ("release", "edit"): NOTES,
    ("gist", "create"): frozenset({"-d", "--desc"}),
    ("gist", "edit"): frozenset({"-d", "--desc"}),
}
BODY_FILE = frozenset({"-F", "--body-file"})
NOTES_FILE = frozenset({"-F", "--notes-file"})
FILE_FLAGS = {
    ("issue", "create"): BODY_FILE,
    ("issue", "comment"): BODY_FILE,
    ("issue", "edit"): BODY_FILE,
    ("pr", "create"): BODY_FILE,
    ("pr", "comment"): BODY_FILE,
    ("pr", "edit"): BODY_FILE,
    ("pr", "review"): BODY_FILE,
    ("pr", "merge"): BODY_FILE,
    ("pr", "revert"): BODY_FILE,
    ("discussion", "create"): BODY_FILE,
    ("discussion", "comment"): BODY_FILE,
    ("discussion", "edit"): BODY_FILE,
    ("release", "create"): NOTES_FILE,
    ("release", "edit"): NOTES_FILE,
    ("gist", "edit"): frozenset({"-a", "--add"}),
}
# The post is written in the browser, so the command itself publishes nothing.
WEB_ONLY = frozenset({("issue", "create"), ("issue", "comment"), ("pr", "create"), ("pr", "comment")})
# Flags whose value may be an issue URL that is not where the post goes.
LINK_FLAGS = frozenset(
    {
        "--parent",
        "--duplicate-of",
        "--blocked-by",
        "--blocking",
        "--add-blocked-by",
        "--add-blocking",
        "--add-sub-issue",
        "--remove-blocked-by",
        "--remove-blocking",
        "--remove-sub-issue",
    }
)
# Flags whose value would otherwise be taken for the issue or pull request.
OTHER_VALUE_FLAGS = frozenset(
    {
        "--add-assignee",
        "--add-label",
        "--add-project",
        "--add-reviewer",
        "--attach",
        "--author-email",
        "--base",
        "--category",
        "--match-head-commit",
        "--milestone",
        "--reason",
        "--remove-assignee",
        "--remove-label",
        "--remove-project",
        "--remove-reviewer",
        "--type",
    }
)
# Their short forms, which mean something else in other subcommands.
OTHER_SHORT_FLAGS = {
    ("issue", "close"): frozenset({"-r"}),
    ("issue", "edit"): frozenset({"-m"}),
    ("pr", "edit"): frozenset({"-m", "-B"}),
    ("pr", "merge"): frozenset({"-A"}),
    ("discussion", "edit"): frozenset({"-c"}),
}
# Flags that take the text from local git history, which this hook does not read.
LOCAL_TEXT_FLAGS = {
    ("pr", "create"): frozenset({"-f", "--fill", "--fill-first", "--fill-verbose"}),
    ("release", "create"): frozenset({"--notes-from-tag"}),
}
GIST_VALUE_FLAGS = frozenset({"-d", "--desc", "-f", "--filename", "-a", "--add", "-r", "--remove"})
API_RAW_FLAGS = frozenset({"-f", "--raw-field"})
API_TYPED_FLAGS = frozenset({"-F", "--field"})
API_VALUE_FLAGS = (
    API_RAW_FLAGS
    | API_TYPED_FLAGS
    | frozenset({"-X", "--method", "-H", "--header", "--input", "-q", "--jq", "-t", "--template", "--hostname", "--cache", "-p", "--preview"})
)
WRITE_METHODS = frozenset({"POST", "PATCH", "PUT"})
READ_METHODS = frozenset({"GET", "HEAD"})
GITHUB_REPO = re.compile(r"github\.com(?::\d+)?[:/]+([A-Za-z0-9][A-Za-z0-9-]*)/([A-Za-z0-9._-]+)", re.I)
# In `git remote -v` the host may also be an ssh alias such as `github.com-work` or `github-work`.
GITHUB_REMOTE = re.compile(
    r"(?:^|\s|@|://)[\w.-]*github[\w.-]*(?::\d+)?[:/]+([A-Za-z0-9][A-Za-z0-9-]*)/([A-Za-z0-9._-]+)", re.I | re.M
)
# The repository name and the number may be variables; the owner is what matters.
THREAD_URL = re.compile(r"https?://[^/\s]+/([A-Za-z0-9][A-Za-z0-9-]*)/([^/\s]+)/(?:issues|pull|discussions)/[\d\x00]", re.I)
GAP = r"(?:\s|\\\n)+"
FALLBACK_GH = re.compile(
    rf"(?:^|[\s;&|(])gh{GAP}(?:(?:-R|--repo)[\s=]+\S+{GAP})?(?:"
    + "|".join(
        rf"({group}){GAP}(?:(?:-R|--repo)[\s=]+\S+{GAP})?(?:new|{'|'.join(sorted(subs))})\b" for group, subs in POSTS.items()
    )
    + r"|(api)\b(?=.*\s(?:-[fFX]|--(?:raw-)?field\b|--input\b|--method\b)))",
    re.S,
)
# What may name a target in a command that cannot be parsed: -R, GH_REPO, the URL of a thread.
FALLBACK_TARGET = re.compile(
    r"""(?:\s-R[\s=]*|\s--repo[\s=]+|\bGH_REPO=)["']?([^\s"';&|()]+)|(?<![^\s"'])(https?://[^\s"';&|()]+/(?:issues|pull|discussions)/)"""
)
FALLBACK_URL = re.compile(r"https?://[^/]+/([^/]+)/[^/]+/(?:issues|pull|discussions)/")
FALLBACK_CD = re.compile(r"(?:^|[\s;&|({])(?:cd|pushd|popd)(?=\s|$)")
HEREDOC_OPEN = re.compile(r"""(?<!<)<<(?P<dash>-?)[ \t]*(?P<word>'[^'\n]+'|"[^"\n]+"|\\?[A-Za-z_][A-Za-z0-9_]*)""")
# Redirects and plain arguments; not a comment or a line continuation.
WORDS_AFTER_HEREDOC = re.compile(
    r"""((?<!<)<<-?'?KURA_\w+'?)((?:[ \t]+(?:\d*[<>]&\d|(?:(?:\d+|&)?>[>|]?[ \t]*)?(?:"[^"\\\n]*"|'[^'\n]*'|[^\s"';&|<>()#\\][^\s"';&|<>()\\]*)))+)(?=[\s;&|)]|$)"""
)
NEXT_AFTER_HEREDOC = re.compile(r"""<<-?'?KURA_\w+'?(?:[^;"'()`#\\]|"[^"\\]*"|'[^']*')*(;(?!;)(.*))\Z""")
PLACEHOLDER = re.compile(r"^[{:]")
ANSI_C = {"n": "\n", "t": "\t", "r": "\r", "a": "", "b": "", "e": "", "E": "", "f": "", "v": ""}
VARIABLE_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z|[0-9]\Z")
# What the shell acts on in an unquoted heredoc.
HEREDOC_LIVE = re.compile(r"\\([$`\\\n])|`|\$(?:([A-Za-z_][A-Za-z0-9_]*)|\{([A-Za-z_][A-Za-z0-9_]*)\}|[({@*0-9?#!$-])")
STDIN = frozenset({"-", "/dev/stdin", "/dev/fd/0"})
SUBSTITUTIONS = frozenset({"command_substitution", "process_substitution"})
EXPANSIONS = SUBSTITUTIONS | frozenset({"simple_expansion", "expansion", "arithmetic_expansion"})
OUTPUT_OPERATORS = frozenset({">", ">>", ">|", "&>", "&>>", ">&"})
SETS_VARIABLES = frozenset({"read", "mapfile", "readarray", "getopts"})
# Constructs whose body may run or not, so what it assigns or writes is uncertain afterwards.
MAY_NOT_RUN = frozenset({"if_statement", "case_statement", "while_statement", "for_statement", "c_style_for_statement"})
OTHER_BRANCH = frozenset({"elif_clause", "else_clause", "case_item"})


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
    try:
        with open(config_path(), "rb") as handle:
            data = tomllib.load(handle)
    except FileNotFoundError:
        return None
    except (OSError, ValueError):  # ValueError: not TOML, or not UTF-8
        return "invalid"
    # A misspelt or misplaced key would otherwise read as "no terms" and switch the gate off quietly.
    if set(data) != CONFIG_KEYS:
        return "invalid"
    owners, terms = data["own_owners"], data["private_terms"]
    if not isinstance(owners, list) or not isinstance(terms, list):
        return "invalid"
    if not all(isinstance(x, str) for x in owners + terms):
        return "invalid"
    return (
        frozenset(o.strip().lower() for o in owners if o.strip()),
        tuple(sorted({t.strip().lower() for t in terms if len(t.strip()) >= MIN_TERM})),
    )


def load_parser():
    """A tree-sitter-bash parser, or None when the packages cannot be loaded."""
    try:
        import tree_sitter_bash
        from tree_sitter import Language, Parser

        return Parser(Language(tree_sitter_bash.language()))
    except Exception:  # noqa: BLE001 - any import or ABI problem means "no parser"
        return None


def read_text(path: str) -> str | None:
    """Text of a small regular file, or None when it cannot be read before the command runs."""
    try:
        info = os.stat(path)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_FILE:
            return None
        with open(path, "rb") as handle:
            return handle.read(MAX_FILE + 1).decode("utf-8", "replace")
    except (OSError, ValueError):
        return None


def known(word: str) -> bool:
    return "\x00" not in word


def shown(word: str) -> str:
    """A word of the command as a message may print it."""
    return CONTROL_BIDI.sub("", UNKNOWN_PIECE.sub("$…", word))


def readable(text: str) -> str:
    """The text with its unknown pieces blanked, for the search; a variable's name is not text."""
    return UNKNOWN_PIECE.sub(" ", text)


def unescaped(text: str) -> str:
    """A JSON request body with its `\\uXXXX` read, as `json.dumps` writes any non-ASCII term."""
    try:
        return json.dumps(json.loads(text), ensure_ascii=False)
    except (ValueError, RecursionError):
        return ""


def flag_values(args: list[str], names: frozenset[str], value_flags: frozenset[str] = frozenset()) -> list[str]:
    """Values of the named flags, written as `--flag value`, `--flag=value` or `-Xvalue`.

    The word after one of value_flags is that flag's value and is not read as a flag itself.
    """
    values, skip = [], False
    for i, word in enumerate(args):
        if skip:
            skip = False
            continue
        if word in names:
            if i + 1 < len(args):
                values.append(args[i + 1])
            skip = True
            continue
        if word in value_flags:
            skip = True
            continue
        for name in names:
            if name.startswith("--") and word.startswith(name + "="):
                values.append(word[len(name) + 1 :])
            elif len(name) == 2 and word.startswith(name) and len(word) > 2 and not word.startswith("--"):
                values.append(word[2:].removeprefix("="))
    return values


def without_flags(args: list[str], names: frozenset[str], value_flags: frozenset[str] = frozenset()) -> list[str]:
    """The words left once the named flags and their values are taken out."""
    out, skip, keep = [], False, False
    for word in args:
        if skip:
            skip = False
        elif keep:
            keep = False
            out.append(word)
        elif word in names:
            skip = True
        elif word in value_flags:
            keep = True
            out.append(word)
        elif not any(
            word.startswith(name + "=") if name.startswith("--") else word.startswith(name) and not word.startswith("--")
            for name in names
        ):
            out.append(word)
    return out


def positionals(args: list[str], value_flags: frozenset[str] = frozenset()) -> list[str]:
    """Words that are neither flags nor the value that follows one of value_flags; a lone `-` stays."""
    out, skip = [], False
    for word in args:
        if skip:
            skip = False
        elif word in value_flags:
            skip = True
        elif word == "-" or not word.startswith("-"):
            out.append(word)
    return out


def without_paths(words: list[str], paths: set[str]) -> list[str]:
    """The words with these file paths cut out: the path of a body file is not posted."""
    out = []
    for word in words:
        for path in paths:
            if path and word.endswith(path) and (len(word) == len(path) or word[-len(path) - 1] in "=@"):
                word = word[: len(word) - len(path)]
                break
        out.append(word)
    return out


def owner_of(repo: str) -> str | None:
    """The owner in OWNER/REPO, HOST/OWNER/REPO or a GitHub URL; None when it cannot be told."""
    url = GITHUB_REPO.search(repo)
    if url:
        return url.group(1).lower()
    parts = repo.split("/")
    if len(parts) in (2, 3) and parts[-2] and known(parts[-2]):
        return parts[-2].lower()
    return None


class Post:
    """One gh call that publishes text: where it goes, what can be read of it, why it cannot."""

    def __init__(self, kind: str) -> None:
        self.kind = kind  # issue, pr, release, gist or api
        self.owners: set[str] = set()
        self.where = ""
        self.gist = False
        self.unsure = False  # the argument may name a thread in another repository
        self.text: list[str] = []
        self.unreadable: list[str] = []


class Scan:
    """Walks the syntax tree in source order and collects the gh posts it meets."""

    def __init__(self, source: bytes, cwd: str | None) -> None:
        self.source = source
        self.cwd = cwd if cwd and os.path.isabs(cwd) else None
        self.assigned: dict[str, str] = {}  # variables set to a literal
        self.opaque: dict[str, str] = {}  # variables set to something unknown: name -> its piece
        self.serial = 0
        self.exported: set[str] = {"GH_REPO"} if os.environ.get("GH_REPO") else set()
        self.written: dict[str, str] = {}  # file key -> text the command leaves there, or UNKNOWN
        self.remotes: dict[str, set[str]] = {}
        self.posts: list[Post] = []

    # ---- values ----------------------------------------------------------------------------

    def between(self, start: int, end: int) -> str:
        return self.source[start:end].decode("utf-8", "replace")

    def raw(self, node) -> str:
        return self.between(node.start_byte, node.end_byte)

    def top(self, node, types):
        """Nodes of the given types under node, in source order, not looking inside a match."""
        for child in node.children:
            if child.type in types:
                yield child
            else:
                yield from self.top(child, types)

    def heredocs_match_the_shell(self, root) -> bool:
        """The grammar also ends a heredoc at an indented delimiter or one with text after it, and
        reads the rest of the text as commands; the shell wants the delimiter alone on its line. A
        text that opens with a backslash it reads as arguments."""
        for end in self.top(root, {"heredoc_end"}):
            stop = self.source.find(b"\n", end.end_byte)
            line = self.source[self.source.rfind(b"\n", 0, end.start_byte) + 1 : stop if stop >= 0 else None]
            if any(c.type == "<<-" for c in end.parent.children):
                line = line.lstrip(b"\t")
            if line != self.source[end.start_byte : end.end_byte]:
                return False
            start = next((c for c in end.parent.children if c.type == "heredoc_start"), end)
            for child in end.parent.children:
                if start.end_byte <= child.start_byte and not child.type.startswith("heredoc_"):
                    if "\n" in self.between(start.end_byte, child.start_byte + 1):
                        return False
        return True

    def variable(self, name: str) -> str:
        if name in self.assigned:
            return self.assigned[name]
        if name in self.opaque:
            return self.opaque[name]
        if name == "PWD" and self.cwd:
            return self.cwd
        if name in ("HOME", "TMPDIR") and os.environ.get(name):
            return os.environ[name]
        return UNKNOWN if name in CHANGING_VARIABLES else f"\x00{name}\x01"

    def forget(self, name: str) -> None:
        """The variable now holds something this hook cannot know, and not what it held before."""
        self.serial += 1
        self.assigned.pop(name, None)
        self.opaque[name] = f"\x00{name}#{self.serial}\x01"

    def heredoc(self, redirect) -> str:
        """Text of a heredoc, each expansion filled in or left unknown."""
        body = next((c for c in redirect.children if c.type == "heredoc_body"), None)
        if body is None:
            return ""
        start = next((self.raw(c) for c in redirect.children if c.type == "heredoc_start"), "")
        if any(quote in start for quote in "'\"\\"):
            return self.raw(body)
        out, at = [], body.start_byte
        for sub in self.top(body, EXPANSIONS):
            out += [self.live(self.between(at, sub.start_byte)), self.spaced(sub)]
            at = sub.end_byte
        return "".join(out) + self.live(self.between(at, body.end_byte))

    def live(self, text: str) -> str:
        """Heredoc text the grammar gives no node to; it misses backticks and a `$VAR` behind leading blanks."""

        def expand(match) -> str:
            escaped, name = match.group(1), match.group(2) or match.group(3)
            if escaped:
                return "" if escaped == "\n" else escaped
            return self.variable(name) if name else UNKNOWN

        return HEREDOC_LIVE.sub(expand, text)

    def spaced(self, node) -> str:
        """Value of an expansion inside quotes or a heredoc, where its node starts at the blanks before it."""
        raw = self.raw(node)
        return raw[: len(raw) - len(raw.lstrip())] + self.value(node)

    def value(self, node) -> str:
        """What a word expands to; UNKNOWN stands for each piece that only the shell can tell."""
        kind = node.type
        if kind in ("word", "number"):
            return re.sub(r"\\(.)", lambda m: "" if m.group(1) == "\n" else m.group(1), self.raw(node), flags=re.S)
        if kind == "raw_string":
            return self.raw(node)[1:-1]
        if kind == "ansi_c_string":
            return re.sub(r"\\(.)", lambda m: ANSI_C.get(m.group(1), m.group(1)), self.raw(node)[2:-1], flags=re.S)
        if kind == "string":
            out, at = [], node.start_byte
            for child in node.children:
                out.append(self.between(at, child.start_byte))  # blanks and newlines have no node
                at = child.end_byte
                if child.type != '"':
                    out.append(self.value(child) if child.type == "string_content" else self.spaced(child))
            return "".join(out)
        if kind == "$":
            return "$"
        if kind in ("concatenation", "command_name", "translated_string"):
            return "".join(self.value(c) for c in node.children if c.type not in ('"', "$"))
        if kind == "string_content":
            return re.sub(r'\\([$`"\\\n])', lambda m: "" if m.group(1) == "\n" else m.group(1), self.raw(node))
        if kind == "simple_expansion":
            if self.raw(node).strip() in ("$@", "$*"):
                return SPLAT
            name = next((c for c in node.children if c.type == "variable_name"), None)
            if name is None:
                return UNKNOWN
            # The grammar takes the `$ f` of "^foo$ fails" for a variable; to the shell it is text.
            return self.variable(self.raw(name)) if VARIABLE_NAME.match(self.raw(name)) else self.raw(node).lstrip()
        if kind == "expansion":
            if SPLAT_EXPANSION.match(self.raw(node).strip()):
                return SPLAT
            parts = [c for c in node.children if c.type not in ("${", "}")]
            if len(parts) == 1 and parts[0].type == "variable_name":
                return self.variable(self.raw(parts[0]))
        if kind == "command_substitution":
            inner = [c for c in node.named_children if c.type != "comment"]
            if len(inner) == 1 and inner[0].type == "file_redirect":
                out = self.input_text(inner[0]) or UNKNOWN  # `$(<file)`
            else:
                out = self.scoped(node)
            return out.rstrip("\n") if known(out) else UNKNOWN
        if kind == "process_substitution":
            self.scoped(node)
            return UNKNOWN
        for sub in self.top(node, SUBSTITUTIONS):
            self.scoped(sub)
        return UNKNOWN

    def resolve(self, path: str) -> str | None:
        """Absolute path of a file word, or None when it depends on something unknown."""
        if not path or not known(path):
            return None
        path = os.path.expanduser(path)
        if not os.path.isabs(path):
            if self.cwd is None:
                return None
            path = os.path.join(self.cwd, path)
        return os.path.normpath(path)

    def file_key(self, name: str) -> str | None:
        """What identifies a file within this command: its path, or the same unknown variables."""
        path = self.resolve(name)
        if path is not None:
            return path
        return name if name and UNKNOWN not in name else None

    def file_text(self, name: str) -> tuple[str | None, str]:
        """(text, "") of a file as the command will find it, or (None, why it cannot be read)."""
        key = self.file_key(name)
        if key in self.written:
            text = self.written[key]
            return (text, "") if known(text) else (None, f"{shown(name)} 是同一個指令才寫入的")
        path = self.resolve(name)
        if path is None:
            return None, f"{shown(name)} 的路徑在執行前判不出來"
        text = read_text(path)
        return (text, "") if text is not None else (None, f"讀不到 {shown(name)}")

    def input_text(self, redirect) -> str | None:
        """What a `< file` redirect feeds to stdin; None when the redirect is something else."""
        operator = next((c.type for c in redirect.children if not c.is_named), "")
        descriptor = next((self.raw(c) for c in redirect.children if c.type == "file_descriptor"), "")
        targets = redirect.children_by_field_name("destination")
        if operator != "<" or descriptor not in ("", "0") or not targets:
            return None
        content, _ = self.file_text(self.value(targets[0]))
        return UNKNOWN if content is None else content

    # ---- walk ------------------------------------------------------------------------------
    # walk() and the handlers it calls return what the statement writes to stdout when that can be
    # told (`cat` of a heredoc or of readable files), else UNKNOWN.

    def scoped(self, node) -> str:
        """Walk a subshell or substitution; its `cd` and assignments do not leak out."""
        saved = (self.cwd, dict(self.assigned), dict(self.opaque), set(self.exported))
        parts = [c for c in node.named_children if c.type != "comment"]
        out = UNKNOWN
        for part in parts:
            out = self.walk(part)
        self.cwd, self.assigned, self.opaque, self.exported = saved
        # `a && cat f 2>/dev/null` hangs the list under the redirect; `a` may print as well.
        body = parts[0].child_by_field_name("body") if len(parts) == 1 else None
        return out if len(parts) == 1 and (body is None or body.type != "list") else UNKNOWN

    def snapshot(self) -> tuple:
        return self.cwd, dict(self.assigned), dict(self.opaque), dict(self.written)

    def settle(self, before: tuple) -> None:
        """After something that may not have run: whatever it changed is no longer known."""
        cwd, assigned, opaque, written = before
        for name in set(assigned) | set(self.assigned) | set(opaque) | set(self.opaque):
            if assigned.get(name) != self.assigned.get(name) or opaque.get(name) != self.opaque.get(name):
                self.forget(name)
        for key in set(written) | set(self.written):
            if written.get(key) != self.written.get(key):
                self.written[key] = UNKNOWN
        if self.cwd != cwd:
            self.cwd = None

    def assign(self, node, export: bool = False) -> None:
        name = node.child_by_field_name("name")
        value = node.child_by_field_name("value")
        if name is None:
            return
        key = self.raw(name)
        text = self.value(value) if value is not None else ""
        if any(c.type == "+=" for c in node.children):
            text = self.assigned[key] + text if key in self.assigned else UNKNOWN
        if known(text):
            self.assigned[key] = text
            self.opaque.pop(key, None)
        elif UNKNOWN in text:
            self.forget(key)
        else:
            # Built from other unknown variables: still the same value wherever it is used.
            self.assigned.pop(key, None)
            self.opaque[key] = text
        if export:
            self.exported.add(key)

    def stages(self, node) -> list:
        out = []
        for child in node.named_children:
            if child.type == "pipeline":
                out += self.stages(child)
            elif child.type != "comment":
                out.append(child)
        return out

    def pipeline(self, stages: list, feed: str | None, stdin: str | None, extra: tuple[str, ...]) -> str:
        """feed is what the first stage reads; a heredoc written after the pipeline feeds the last."""
        out = UNKNOWN
        for i, stage in enumerate(stages):
            last = i == len(stages) - 1
            out = self.walk(stage, stdin if last and stdin is not None else feed, extra if last else ())
            feed = out
        return out

    def walk(self, node, stdin: str | None = None, extra: tuple[str, ...] = ()) -> str:
        kind = node.type
        if kind == "command":
            return self.command(node, stdin, extra)
        if kind == "redirected_statement":
            return self.redirected(node, stdin, extra)
        if kind == "pipeline":
            return self.pipeline(self.stages(node), None, stdin, extra)
        if kind in SUBSTITUTIONS or kind in ("subshell", "function_definition"):
            self.scoped(node)
        elif kind == "variable_assignment":
            self.assign(node)
        elif kind == "declaration_command":
            # `export`, or `declare -x` and `typeset -x`.
            export = any(c.type == "export" or re.match(r"-\w*x", self.raw(c)) for c in node.children)
            for child in node.named_children:
                if child.type == "variable_assignment":
                    self.assign(child, export)
                elif export and child.type in ("word", "variable_name"):
                    self.exported.add(self.raw(child))
        elif kind == "unset_command":
            for child in node.named_children:
                self.forget(self.raw(child))
                self.exported.discard(self.raw(child))
        else:
            if kind == "for_statement":
                variable = node.child_by_field_name("variable")
                if variable is not None:
                    self.forget(self.raw(variable))
            # list, if/for/while bodies, compound statements, program: a heredoc that follows such
            # a group feeds its last statement.
            children = [c for c in node.named_children if c.type != "comment"]
            # `a || b` runs b only when a fails; `a && b` is read as the sequence it is meant to be.
            alternative = kind == "list" and any(c.type == "||" for c in node.children)
            before = self.snapshot() if kind in MAY_NOT_RUN else None
            moved = False
            for i, child in enumerate(children):
                last = i == len(children) - 1
                if before is not None and child.type in OTHER_BRANCH:
                    # Another branch starts where the statement did, not where the one before it ended.
                    moved = moved or self.cwd != before[0]
                    self.settle(before)
                    self.cwd = before[0]
                if alternative and last:
                    before = self.snapshot()
                # `cat f | a && b`: the grammar pipes into the whole list.
                self.walk(child, stdin if last or kind == "list" else None, extra if last else ())
            if before is not None:
                self.settle(before)
                if moved:
                    self.cwd = None
        return UNKNOWN

    def redirected(self, node, stdin: str | None, extra: tuple[str, ...]) -> str:
        body = node.child_by_field_name("body")
        # The grammar hangs `a && b > file` under one redirect; the shell redirects only `b`, after
        # `a` has run, or for `a || b > file` only if it failed.
        before = None
        while body is not None and body.type == "list":
            parts = [c for c in body.named_children if c.type != "comment"]
            alternative = any(c.type == "||" for c in body.children)
            for part in parts[:-1]:
                self.walk(part, stdin)
            if alternative and before is None:
                before = self.snapshot()
            body = parts[-1] if parts else None
        queue = [c for c in node.children if c.type.endswith("_redirect")]
        words = list(extra)
        previous = body
        text = stdin
        outputs: list[tuple[str, str | None, bool]] = []
        piped, then = [], []
        while queue:
            redirect = queue.pop(0)
            # The grammar drops a lone `-` that stands in front of a redirect.
            if previous is not None and self.between(previous.end_byte, redirect.start_byte).strip() == "-":
                words.append("-")
            previous = redirect
            if redirect.type == "heredoc_redirect":
                text = self.heredoc(redirect)
                # `cmd <<EOF | next`, `cmd <<EOF && next`, `cmd <<EOF > file` and `cmd <<EOF arg`
                # all hang what follows the delimiter under the heredoc node.
                alternative = any(c.type == "||" for c in redirect.children)
                for i, child in enumerate(redirect.children):
                    if child.type.endswith("_redirect"):
                        queue.append(child)
                    elif child.type == "pipeline":
                        piped.append(child)
                    elif redirect.field_name_for_child(i) == "right":
                        then.append((child, alternative))
                    elif child.is_named and not child.type.startswith("heredoc_"):
                        words.append(self.value(child))
            elif redirect.type == "herestring_redirect":
                text = self.value(redirect.named_children[-1]) if redirect.named_children else ""
            elif redirect.type == "file_redirect":
                operator = next((c.type for c in redirect.children if not c.is_named), "")
                targets = [self.value(c) for c in redirect.children_by_field_name("destination")]
                if not targets:
                    continue
                # Words after the target are further arguments of the command.
                words += targets[1:]
                descriptor = next((self.raw(c) for c in redirect.children if c.type == "file_descriptor"), "")
                fed = self.input_text(redirect)
                if fed is not None:
                    text = fed
                elif operator in OUTPUT_OPERATORS and not (operator == ">&" and (targets[0].isdigit() or targets[0] == "-")):
                    outputs.append((operator, self.file_key(targets[0]), descriptor in ("", "1")))
        out = self.walk(body, text, tuple(words)) if body is not None else UNKNOWN
        for operator, key, stdout in outputs:
            if key is not None:
                self.written[key] = out if stdout and operator in (">", ">|") and known(out) else UNKNOWN
        if any(stdout for _, _, stdout in outputs):
            out = UNKNOWN
        for tail in piped:
            out = self.pipeline(self.stages(tail), out, None, ())
        if before is not None:
            self.settle(before)
        for statement, alternative in then:
            before = self.snapshot()
            self.walk(statement)
            if alternative:
                self.settle(before)
        return out

    def command(self, node, stdin: str | None, extra: tuple[str, ...]) -> str:
        prefix: dict[str, str] = {}
        for child in node.children:
            if child.type == "variable_assignment":
                name, value = child.child_by_field_name("name"), child.child_by_field_name("value")
                if name is not None:
                    prefix[self.raw(name)] = self.value(value) if value is not None else ""
            elif child.type == "herestring_redirect":
                stdin = self.value(child.named_children[-1]) if child.named_children else ""
            elif child.type == "file_redirect":  # written in front of the command
                fed = self.input_text(child)
                stdin = stdin if fed is None else fed
        name_node = node.child_by_field_name("name")
        if name_node is None:
            return UNKNOWN
        words, previous = [self.value(name_node)], name_node
        for argument in node.children_by_field_name("argument"):
            # The grammar splits a word at a backslash-newline; the shell does not.
            if len(words) > 1 and self.between(previous.end_byte, argument.start_byte) == "\\\n":
                words[-1] += self.value(argument)
            else:
                words.append(self.value(argument))
            previous = argument
        words += extra
        while words:
            head = words[0]
            if head in WRAPPERS:
                words = words[1:]
            elif head == "env":
                words = words[1:]
                while words and (words[0].startswith("-") or ASSIGNMENT.match(words[0])):
                    found = ASSIGNMENT.match(words[0])
                    if found:
                        prefix[found.group(1)] = found.group(2)
                    words = words[2:] if words[0] in ENV_VALUE_FLAGS else words[1:]
            elif head == "timeout":
                words = words[1:]
                while words and words[0].startswith("-"):
                    words = words[2:] if words[0] in TIMEOUT_VALUE_FLAGS else words[1:]
                words = words[1:]  # the duration
            else:
                break
        if not words or not known(words[0]):
            return UNKNOWN
        program, args = os.path.basename(words[0]), words[1:]
        if program == "gh":
            post = self.gh(args, prefix, stdin)
            if post is not None:
                self.posts.append(post)
        elif program == "cd":
            targets = positionals(args)
            if not targets:
                self.cwd = os.environ.get("HOME") or None
            else:
                self.cwd = None if targets[0] == "-" else self.resolve(targets[0])
        elif program in ("pushd", "popd"):
            self.cwd = None
        elif program in SETS_VARIABLES or (program == "printf" and "-v" in args):
            for word in args:
                if word.isidentifier():
                    self.forget(word)
        elif program == "cat":
            parts = []
            for name in args or ["-"]:  # a flag is read as a file that is not there
                content = stdin if name in STDIN else self.file_text(name)[0]
                parts.append(UNKNOWN if content is None else content)
            return "".join(parts)
        elif program == "tee":
            keeps = stdin is not None and known(stdin) and not any(a in ("-a", "--append") for a in args)
            for name in positionals(args):
                key = self.file_key(name)
                if key is not None:
                    self.written[key] = stdin if keeps else UNKNOWN
            return UNKNOWN if stdin is None else stdin
        return UNKNOWN

    # ---- gh --------------------------------------------------------------------------------

    def remote_owners(self, cwd: str | None) -> set[str]:
        if not cwd or not os.path.isdir(cwd):
            return set()
        if cwd not in self.remotes:
            try:
                run = subprocess.run(
                    ["git", "-C", cwd, "remote", "-v"],
                    capture_output=True,
                    text=True,
                    timeout=GIT_SECONDS,
                    check=False,
                    env={**os.environ, "GIT_OPTIONAL_LOCKS": "0"},
                )
                self.remotes[cwd] = {m.group(1).lower() for m in GITHUB_REMOTE.finditer(run.stdout or "")}
            except (OSError, subprocess.SubprocessError):
                self.remotes[cwd] = set()
        return self.remotes[cwd]

    def gh(self, words: list[str], prefix: dict[str, str], stdin: str | None) -> Post | None:
        if "--help" in words or "-h" in words:
            return None
        # The group and the subcommand come first, with at most -R in front of or between them.
        plain = positionals(without_flags(words, REPO_FLAGS))
        if not plain or (plain[0] != "api" and plain[0] not in POSTS):
            return None
        group, sub = plain[0], ""
        at = words.index(group)
        if group != "api":
            sub = plain[1] if len(plain) > 1 else ""
            if sub not in words[at + 1 :]:
                return None
            at = words.index(sub, at + 1)
            sub = "create" if sub == "new" else sub  # gh's built-in alias
            if sub not in POSTS[group]:
                return None
        key = (group, sub)
        post = Post(group)
        text_flags, file_flags = TEXT_FLAGS.get(key, frozenset()), FILE_FLAGS.get(key, frozenset())
        # The word after any of these is a value, whatever it looks like.
        value_flags = REPO_FLAGS | text_flags | file_flags | LINK_FLAGS
        value_flags |= OTHER_VALUE_FLAGS | OTHER_SHORT_FLAGS.get(key, frozenset())
        value_flags |= API_VALUE_FLAGS if group == "api" else GIST_VALUE_FLAGS if group == "gist" else frozenset()
        repos = flag_values(words[:at], REPO_FLAGS) + flag_values(words[at + 1 :], REPO_FLAGS, value_flags)
        args = without_flags(words[at + 1 :], REPO_FLAGS, value_flags)
        texts: list[str] = []
        files: list[str] = []
        inputs: list[str] = []  # JSON request bodies
        published: list[str] = []  # files whose names are posted with them
        settled = False  # the command itself says where the post goes

        if group == "api":
            typed = flag_values(args, API_TYPED_FLAGS, value_flags)
            raws = flag_values(args, API_RAW_FLAGS, value_flags)
            inputs = flag_values(args, frozenset({"--input"}), value_flags)
            methods = flag_values(args, frozenset({"-X", "--method"}), value_flags)
            method = (methods[-1] if methods else ("POST" if typed or raws or inputs else "GET")).upper()
            endpoint = (positionals(args, value_flags) or [""])[0]
            route = endpoint.split("github.com/", 1)[-1].strip("/")
            # DELETE, or a method that cannot be told, counts as a write once there is something to send.
            writes = method in WRITE_METHODS or (method not in READ_METHODS and bool(typed or raws or inputs))
            if route == "graphql" or not writes:
                return None
            parts = route.split("/")
            if parts[0] == "gists":
                post.gist, post.where, settled = True, "gist", True
            elif parts[0] in ("repos", "orgs") and len(parts) > 1 and not PLACEHOLDER.match(parts[1]):
                settled = True
                post.where = shown("/".join(parts[1:3] if parts[0] == "repos" else parts[1:2]))
                if parts[1] and known(parts[1]):
                    post.owners = {parts[1].lower()}
            elif parts[0] != "repos":
                post.where, settled = shown(endpoint) or "gh api", True
            # Only -F reads `@file`; with -f the value is the text itself, `@mention` included.
            texts += [field.partition("=")[2] for field in raws]
            for field in typed:
                content = field.partition("=")[2]
                if content.startswith("@"):
                    files.append(content[1:])
                else:
                    texts.append(content)
            files += inputs
        else:
            # Nothing is posted when the browser takes over or the pull request is only printed.
            if key in WEB_ONLY and ("-w" in args or "--web" in args):
                return None
            if key == ("pr", "create") and "--dry-run" in args:
                return None
            texts += flag_values(args, text_flags, value_flags)
            files += flag_values(args, file_flags, value_flags)
            local = sorted(LOCAL_TEXT_FLAGS.get(key, frozenset()).intersection(args))
            # --fill supplies only what --title and --body leave out.
            whole = flag_values(args, TITLE, value_flags) and (flag_values(args, BODY, value_flags) or files)
            if local and not (key == ("pr", "create") and whole):
                post.unreadable.append(f"{local[0]} 的文字取自本機的 commit 或 tag")
            if group == "gist":
                post.gist, post.where, settled = True, "gist", True
                names = positionals(args, value_flags)
                # `gh gist create` with no file reads stdin; `gh gist edit <id> <file>` replaces a file.
                published = files + ((names or ["-"]) if sub == "create" else names[1:])
                files = []
            elif group in ("issue", "pr", "discussion") and sub != "create":
                # The issue or pull request may be given as a URL, which then names the repository.
                threads = positionals(args, value_flags)
                # "$PR" may hold a URL; a discussion comment's node id says nothing of its repository.
                thread = threads[0] if threads else ""
                post.unsure = (
                    thread.startswith("\x00")
                    or ("://" in thread and not known(thread))
                    or (group == "discussion" and thread.startswith("DC_"))
                )
                for word in threads:
                    found = THREAD_URL.match(word)
                    if found:
                        post.owners, settled = {found.group(1).lower()}, True
                        post.where = shown(f"{found.group(1)}/{found.group(2)}")
                        break

        if not settled:
            named = repos[-1] if repos else prefix.get("GH_REPO")
            if named is None and "GH_REPO" in self.exported:
                held = (self.assigned.get("GH_REPO"), self.opaque.get("GH_REPO"), os.environ.get("GH_REPO"))
                named = next((value for value in held if value is not None), None)
            if named:
                post.unsure = False
                owner = owner_of(named)
                post.owners, post.where = ({owner} if owner else set()), shown(named)
            elif self.cwd is None:
                post.where = "判不出的工作目錄"
            else:
                post.owners = self.remote_owners(self.cwd)
                post.where = "工作目錄的 repository（" + ("、".join(sorted(post.owners)) or "讀不到 remote") + "）"
                if post.unsure:
                    post.where += "或引數指到的別處"

        post.text.append(readable(" ".join(without_paths(words, set(files)))))
        if any(SPLAT in word for word in words):
            post.unreadable.append('引數來自 "$@" 或陣列，看不出裡面有沒有標題或內文')
        if any(not known(t) for t in texts):
            post.unreadable.append("標題或內文含查不出值的變數或命令替換")
        for name in files + published:
            if name in STDIN:
                if stdin is None:
                    post.unreadable.append("內文來自 stdin，指令裡看不到")
                elif not known(stdin):
                    post.unreadable.append("內文來自查不出內容的 pipe 或 heredoc")
                    post.text.append(readable(stdin))
                else:
                    post.text += [stdin, unescaped(stdin)] if name in inputs else [stdin]
                continue
            content, why = self.file_text(name)
            if content is None:
                post.unreadable.append(why)
            else:
                post.text += [content, unescaped(content)] if name in inputs else [content]
        return post


def plain_heredocs(command: str) -> tuple[str, str]:
    """(the command with its heredocs written the way the grammar reads, the command without their text).

    The grammar fails on `<<'EOF' 2>&1 | tail` and `<<'EOF'; next`, and ends a heredoc at a line that
    only resembles the delimiter. Redirects and arguments move in front of the heredoc, what follows `;` moves
    behind it, and the delimiter becomes a word its text does not hold; the shell reads both alike.
    """
    lines, out, heads, at = command.split("\n"), [], [], 0
    while at < len(lines):
        line = lines[at]
        at += 1
        openers = list(HEREDOC_OPEN.finditer(line))
        ends, start = [], at
        for opener in openers:
            word, tabs = opener.group("word").strip("'\"\\"), opener.group("dash")
            end = next((n for n in range(start, len(lines)) if (lines[n].lstrip("\t") if tabs else lines[n]) == word), None)
            if end is None:
                break
            quoted = opener.group("word")[0] in "'\"\\"
            if not quoted and end > start and re.search(r"(?<!\\)(?:\\\\)*\\\Z", lines[end - 1]):
                # Shells disagree on a delimiter behind a continued line, so where the text ends is open.
                return command, command
            ends.append((start, end))
            start = end + 1
        if not openers or len(ends) != len(openers):  # no heredoc, or `<<` inside a string
            out.append(line)
            heads.append(line)
            continue
        heads.append(line)
        bodies, renamed, last = [], "", 0
        for opener, (first, end) in zip(openers, ends):
            text = lines[first:end]
            name, held = f"KURA_{len(out)}_{first}", "\n".join(text)
            while name in held:
                name += "_"
            quote = "'" if opener.group("word")[0] in "'\"\\" else ""
            renamed += line[last : opener.start()] + f"<<{opener.group('dash')}{quote}{name}{quote}"
            last = opener.end()
            bodies += [*text, name]
        renamed += line[last:]
        renamed = WORDS_AFTER_HEREDOC.sub(lambda m: f"{m.group(2).strip()} {m.group(1)}", renamed)
        following = NEXT_AFTER_HEREDOC.search(renamed) if len(openers) == 1 else None
        out.append(renamed[: following.start(1)] if following else renamed)
        out += bodies
        if following:
            out.append(following.group(2))
        at = start
    return "\n".join(out), "\n".join(heads)


def fallback_posts(command: str, heads: str, cwd: str | None) -> list[Post]:
    """Without a usable syntax tree: one coarse post per command, searched whole.

    It is taken for the user's own only when everything that may name a target (looked for in heads,
    the command without its heredoc text) names one of their owners.
    """
    kinds = [m.group(m.lastindex) for m in FALLBACK_GH.finditer(heads)]
    found = FALLBACK_GH.search(command)
    if not found:
        return []
    post = Post(found.group(found.lastindex))
    post.gist = "gist" in kinds or post.kind == "gist"
    named = 0
    for match in FALLBACK_TARGET.finditer(heads):
        value = match.group(match.lastindex)
        url = FALLBACK_URL.match(value)
        owner = url.group(1).lower() if url else owner_of(value)
        if owner and re.fullmatch(r"[a-z0-9][a-z0-9-]*", owner):
            post.owners.add(owner)
            named += 1
        elif "$" in value or "`" in value:
            post.unsure = True
    if "api" in kinds or post.kind == "api":
        post.unsure = True
    elif named < max(1, len(kinds)):
        # Some post names no target, so where the command runs decides it.
        ambient = os.environ.get("GH_REPO")
        if ambient:
            owner = owner_of(ambient)
            post.owners |= {owner} if owner else set()
            post.unsure = post.unsure or not owner
        elif FALLBACK_CD.search(heads):
            post.unsure = True
        else:
            here = Scan(b"", cwd).remote_owners(cwd)
            post.owners |= here
            post.unsure = post.unsure or not here
    post.where = "解析不了的指令（" + shown(" ".join(found.group(0).split())) + "）"
    post.text.append(command)
    return [post]


def scan_posts(parser, command: str, cwd: str | None) -> list[Post] | None:
    """The posts of a command, or None when the grammar cannot read it as the shell does."""
    source = command.encode("utf-8", "replace")
    if parser.parse(source).root_node.has_error:
        return None  # plain_heredocs is stricter than the shared rewrite of such a line.
    source = as_the_shell_reads(source, lambda data: parser.parse(data).root_node)
    tree = parser.parse(source)
    scan = Scan(source, cwd)
    if not scan.heredocs_match_the_shell(tree.root_node):
        return None
    scan.walk(tree.root_node)
    return scan.posts


def find_posts(command: str, cwd: str | None) -> list[Post]:
    parser = load_parser() if len(command) <= MAX_COMMAND else None
    posts = scan_posts(parser, command, cwd) if parser is not None else None
    if posts is not None:
        return posts
    rewritten, heads = plain_heredocs(command)
    if parser is not None and rewritten != command:
        posts = scan_posts(parser, rewritten, cwd)
    return posts if posts is not None else fallback_posts(command, heads, cwd)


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


REWRITE = {
    "api": "文字用字面值的 `-f key=value`，或先寫成檔案再用 `-F key=@<絕對路徑>`；不要用查不出值的 `$VAR`、`$(…)` 或 pipe 的 stdin。",
    "gist": "檔案用字面的絕對路徑，不要從 pipe 的 stdin 或同一個指令才產生的檔案；超過 512 KB 的檔案本 hook 不讀，請使用者確認後自行貼出。",
    "release": "先用 Write 工具或另一個指令把 notes 寫成檔案，再以 `--notes-file <絕對路徑>` 傳入；標題用字面值，不要用 `--notes-from-tag`。",
}
REWRITE_DEFAULT = (
    "先用 Write 工具或另一個指令把內文寫成檔案，再以 `--body-file <絕對路徑>` 傳入，或用 "
    "`--body \"$(cat <<'EOF' … EOF)\"`；標題與內文不要用查不出值的 `$VAR`、`$(…)` 或 pipe 的 stdin，"
    "`gh pr create` 不要用 `--fill`。"
)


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
            "[outbound-post-gate] 設定檔 " + str(config_path()) + " 讀不懂（只能有字串陣列 own_owners 與 "
            "private_terms 兩個 key，兩個都要有），無法檢查這則 gh 貼文。請使用者修好設定檔，或確認後照貼。",
        )
    own, terms = config
    if not terms:
        return None
    denied: list[Post] = []
    asked: list[tuple[Post, list[str], str]] = []
    for post in posts:
        outside = sorted(o for o in post.owners if o not in own)
        if post.owners and not outside and not post.gist and not post.unsure:
            continue
        is_outside = bool(outside) or post.gist
        haystack = "\n".join(post.text).lower()
        hits = [t for t in terms if t in haystack]
        # Unreadable text is rewritten first: once it can be read, a term in it asks.
        if post.unreadable and is_outside:
            denied.append(post)
        elif hits:
            asked.append((post, hits, "（不是你自己的 owner）" if is_outside else "（判不出是不是你自己的 owner）"))
    if denied:
        for post in denied:
            audit({"session": session, "target": post.where, "reason": "unreadable"})
        return answer(
            "deny",
            "[outbound-post-gate] 這個指令的 gh 貼文在執行前讀不到內文，無法檢查私有字樣："
            + "；".join(f"{post.where}（不是你自己的 owner）：{'、'.join(post.unreadable)}" for post in denied)
            + "。原指令沒有執行。改成讀得到的寫法再送一次："
            + "".join(dict.fromkeys(REWRITE.get(post.kind, REWRITE_DEFAULT) for post in denied)),
        )
    if asked:
        for post, hits, _ in asked:
            audit({"session": session, "target": post.where, "reason": "terms", "matched": len(hits)})
        return answer(
            "ask",
            "[outbound-post-gate] 這個指令的 gh 貼文含私有字樣："
            + "；".join(
                f"{post.where}{verdict}：{'、'.join(hits)}" + ("（另有讀不到的內文）" if post.unreadable else "")
                for post, hits, verdict in asked
            )
            + "。先把草稿給使用者看並拿掉這些字樣；使用者確認要照貼才同意。"
            "若這只是文件或測試資料提到該指令，內容改走 Write／Edit 落檔。",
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
