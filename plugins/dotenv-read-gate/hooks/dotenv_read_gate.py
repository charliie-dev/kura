# Adapted from GGGODLIN/gggodlin-cc-harness hooks/dotenv-read-gate.py (MIT, see LICENSE-gggodlin-cc-harness).
"""環境變數秘密檔（.env / .dev.env 等）讀取攔截 gate。

0. Threat model：
- 防誠實但健忘的 agent 在查看設定檔時直接呼叫 Read 讀取 .env / .dev.env / .env.local，
  或在 Bash 以 cat / head / 黑名單 sed / 無錨定 grep 印出整檔秘密（避免查看設定時將資料庫密碼或 API 金鑰明文印進對話）。
- 字串比對型 gate：不承諾完整語意，只認常見入口，認不出來就 fail closed。
- 不承諾區分「執行該指令」與「談論該指令的文字」：heredoc 內文、測試 payload、文件段落若含直接讀取
  .env 的指令字樣也會命中；遇到這種誤擋，內容改走 Write／Edit 落檔再執行。
- 不防同一 OS 使用者或刻意構造混淆路徑主動規避。
- key-list 管線（只印 key 名）的檔案目標若是純 `$NAME`／`${NAME}`，視同字面路徑放行，不追蹤變數實際指向
  哪個檔；`${x:-…}`、`$@`、`$1`、萬用字元、大括號展開、命令替換與行程替換仍拒絕。
- 只防讀出內容，不防列出檔名或寫入：echo／printf 不讀檔，含重導向（`echo '.env*' >> .gitignore`）也放行，
  `$(…)` 內的讀取照查，反引號與 `<(…)`／`>(…)` 拒絕；`ls`／`find`／`fd`（無 -x／-X／--exec）只列檔名，放行。
- 排除選項的值只指出「不讀哪些檔」，比對前先移除：`--exclude`／`--exclude-dir`（不含會讀檔的
  `--exclude-from`）、rg 的 `-g`／`--glob`／`--iglob` 帶 `!` 的否定 glob、fd 之後的 `-E`。同一子句其他位置
  仍有 .env 字樣照常檢查；沒有 `!` 的 glob 與 `--include` 是納入，不移除。不承諾：任意程式（如自寫 script）收到
  `--exclude .env` 仍可能去讀它，threat model 只認誠實寫法。
- varlock（varlock.dev）：秘密不放 .env，改由 .env.schema 描述、plugin 在執行時取值；.env.schema 屬範本檔，
  Read 放行。會以明文印出 sensitive 值的 varlock 用法改為 ask（不是 deny）：`varlock printenv`、`varlock reveal`、
  `varlock load` 帶 json／env／shell／json-full 格式（含 `-f=json`）且沒有 `--agent`、`varlock run -- printenv`／
  無參數的 `env`、`varlock run --no-redact-stdout` 或 `_VARLOCK_REDACT_STDOUT=false`（關閉遮蔽）。varlock 前的
  wrapper、runner 與其選項、shell 關鍵字（`for … do`、`if … then`、`time`、`env A=1`、`mise x --`、
  `pnpm --filter x exec`）都會略過；`sh -c` 字串、`$(…)` 與反引號內文遞迴檢查；只記載指令的 heredoc 內文
  不算；`--help` 放行。varlock 自己會遮蔽的用法放行：`varlock load`（pretty）、
  `varlock load --agent`、`varlock explain`、一般的 `varlock run -- 指令`。不承諾：`varlock run -- sh -c '… | base64'`
  這類先變形再印出的寫法（varlock 認不出），屬刻意規避；以 2026-12 的 varlock 1.x 和假秘密實測。
- shell 註解只在本 gate 能完整解析的位置略過（字首的 `#`，且同一命令先前沒有 `(`、反引號、heredoc、
  `${`、`$[`、`$'` 或跳脫換行）；其餘位置的 `#` 一律當一般字元，照樣檢查。

1. Surface 四分表與 Locked 面自身路徑：
| 類別 | 範圍 |
|---|---|
| Locked | kura plugins/dotenv-read-gate/（本檔、hooks.json、_kura_run.py）、各 agent 的 plugin 啟用設定 |
| Editable | 一般程式碼、設定範本檔（.env.example/.sample/.template/.dist/.schema/.defaults）、白名單 key 查詢指令 |
| Append-only | ~/.local/state/agent-hooks/dotenv-read-audit.jsonl（僅記 deny 事件的時間、session、工具與路徑，不記秘密內容） |
| Human-controlled | ~/.local/state/agent-hooks/dotenv-read-gate.off（recovery sentinel）、.env 秘密檔本身 |

Locked 面三條自身路徑：
- bootstrap：使用者加入 kura marketplace 並安裝、啟用 plugin（Claude Code `/plugin`、Codex
  `codex plugin install`、Grok `grok plugin install --trust`），hooks.json 隨 plugin 一起生效。
- update：本 gate 僅攔受保護 .env* 路徑的 Read 與 Bash 讀取；本檔與 hooks.json 的修改不受影響，
  走 kura repo 的 git commit，再由使用者更新 plugin。
- recovery：建立 ~/.local/state/agent-hooks/dotenv-read-gate.off sentinel 檔（或設環境變數 DOTENV_READ_GATE_OFF=1）立即放行；
  或停用 plugin。

4. 繞行場景表：
1. 直接 Read .env / .dev.env / .env.local → Read 分支由 is_protected_dotenv_path 攔截。
2. 改用 Bash `cat .dev.env` 或黑名單 `sed -E 's/SECRET=.*/***/' .dev.env`（黑名單遮罩易漏）→ Bash 分支因不符合
   「只印 key 名」或「非敏感白名單 key 錨定 grep」而 fail-closed deny。
3. 在合法管線後串接 `; cat .env` 或夾帶 `-A 5` / `-v` 展開相鄰秘密行 → Bash 分支拆解所有子句並禁止上下文與反轉旗標。
4. 餵入損毀 JSON 或觸發執行期例外試圖讓 hook crash 放行 → 最外層 try/except 一律輸出 permissionDecision: "deny"（fail closed）。
5. 用背景 `&` 串接第二個指令（`ls .env & cat .env`、`ls .env&cat .env`）→ 子句切分把單一 `&` 也當分隔，
   `>&`、`&>`、`<&`、`|&` 重導向不切；`# 註解` 只略過真正的註解，`"# x"`、`\\#x`、`word#x` 照樣檢查。
6. `git -c core.fsmonitor=<cmd>`／`-ccore.fsmonitor=…`／`--config-env` 讓 git 執行任意指令，或在 git 前加
   環境變數指派 → git 分支拒絕這些形式；`git diff` 只在全部選項都屬 name/stat 類 metadata 時放行。
7. `.env<slug>.env`（`.env2.env`、`.env-prod.env`）檔名，或在 token 中夾控制／bidi 字元（`.e\\x01nv`）→
   路徑判定先剝除控制字元再比對，預篩不因控制字元漏判。
8. key-list 管線改用未知 grep 選項（`-f`、`-r`、`--file=` 等）、在第一個運算元後再放選項，或 pattern 不是
   錨定的 key 名 → grep 參數改為白名單解析，認不出的一律拒絕。
9. 用萬用字元或大括號展開代替字面檔名（`cat .env*`、`grep -h . .env*`、`cat *.env`、`cat .env{,.local}`）→
   路徑判定先做大括號展開（最多 64 個），含 `*?[` 的 basename 只要可能符合常見秘密檔名（.env、.env.local、
   dev.env 等樣本）或其字面拼法本身就受保護，即視同受保護路徑；`ls .env*` 等 metadata 子句照舊放行，
   key-list 管線的目標仍不收萬用字元（見 threat model）。未涵蓋：整段命令沒有字面 `.env` 的混淆拼法
   （`cat .e?v`、`cat .en*`）與 `{a..b}` 序列展開，屬刻意構造，threat model 不防。
10. 借放行形狀夾帶讀取：`echo x | cat .env`、`echo $(< .env)`、`echo <(cat .env)`、`rg -g '!.env' .env.local`、
   `rg -g '.env*' x`、`grep --exclude-from=.env`、`fd -H .env -x cat`、`fd -H .env | xargs cat` → echo 的下游
   仍須是安全 filter，`$(…)` 內子句逐一檢查，`<(` 拒絕；只移除否定排除值，而且只在該值所屬命令的那一段
   管線移除（`fd x | grep -E . .env` 的 `-E` 屬於 grep，.env 照查）；fd 帶執行旗標或接非安全下游即拒絕。

"""

from __future__ import annotations

import json
import os
import re
import shlex
import sys

DEFAULT_SENTINEL = ".local/state/agent-hooks/dotenv-read-gate.off"
LOG_LIMIT = 512 * 1024

SAFE_SUFFIXES = (
    ".example",
    ".sample",
    ".template",
    ".dist",
    ".schema",
    ".defaults",
    ".md",
    ".txt",
    ".py",
    ".sh",
    ".js",
    ".ts",
    ".mjs",
    ".cjs",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".lock",
    ".test",
    ".spec",
)

SENSITIVE_KEY_FRAGMENTS = (
    "PASS",
    "SECRET",
    "KEY",
    "TOKEN",
    "CRED",
    "AUTH",
    "PRIV",
    "PWD",
    "DSN",
    "CONN",
    "COOKIE",
    "SALT",
    "HASH",
    "CERT",
    "SIGN",
    "BEARER",
    "DATABASE_URL",
    "DB_URL",
    "REDIS_URL",
    "MONGO_URL",
    "POSTGRES",
    "MYSQL",
    "AMQP",
    "BROKER",
    "WEBHOOK",
    "MNEMONIC",
    "SEED",
)

METADATA_COMMANDS = frozenset(
    {
        "test",
        "[",
        "[[",
        "ls",
        "stat",
        "wc",
        "file",
        "rm",
        "mv",
        "cp",
        "touch",
        "chmod",
        "ln",
    }
)

GIT_SAFE_SUBCOMMANDS = frozenset(
    {
        "status",
        "ls-files",
        "check-ignore",
        "rm",
        "mv",
        "add",
        "restore",
        "checkout",
    }
)
GIT_DIFF_METADATA_FLAGS = frozenset(
    {
        "--name-only",
        "--name-status",
        "--stat",
        "--numstat",
        "--shortstat",
    }
)
GIT_DIFF_METADATA_MODIFIERS = frozenset(
    {
        "--cached",
        "--staged",
        "--no-index",
        "--merge-base",
        "--no-ext-diff",
        "--no-textconv",
        "--no-color",
        "--relative",
        "--compact-summary",
        "-z",
    }
)
GIT_DIFF_METADATA_VALUE_OPTIONS = {
    "--diff-filter": r"[ACDMRTUXBacdmrtuxb]+",
    "--stat-width": r"[0-9]+",
    "--stat-name-width": r"[0-9]+",
    "--stat-graph-width": r"[0-9]+",
    "--stat-count": r"[0-9]+",
}


CONTROL_BIDI = r"[\x00-\x1f\x7f‪-‮⁦-⁩]"  # noqa: PLE2502 - matches bidi controls on purpose
STDERR_REDIRECT = r"(?:^|\s)(?:(?:[12&]?>/dev/null)|2>&1)(?=\s|$)"
SAFE_TEXT_HEREDOC_OPENER = r"^(?P<prefix>\s*[^<#|\r\n`]*\S)\s*(?<!\\)<<(?P<strip_tabs>-)?\s*\'(?P<delimiter>[^\'\r\n]+)\'(?P<suffix>\s*(?:>>?\s*[^\s;&|<>]+)?)\s*$"
SAFE_HEREDOC_CMD = (
    r"^\s*(?:"
    r"git\s+(?:-C\s+\S+\s+)?commit\b.*-F\s*-"
    r"|gh\s+(?:pr|issue)\s+(?:create|edit|comment)\b"
    r"|(?:cat|tee)\s*(?:-a\s+)?(?:>>?\s*(?P<dest>[^\s;&|<>]+))?\s*"
    r")$"
)
SAFE_STREAM_FILTER_HEADS = frozenset(
    {
        "tr",
        "sort",
        "uniq",
        "head",
        "tail",
        "wc",
        "cut",
        "paste",
        "column",
        "grep",
        "egrep",
        "rg",
        "awk",
        "sed",
    }
)
FIND_UNSAFE_FLAGS = frozenset(
    {
        "-exec",
        "-execdir",
        "-ok",
        "-okdir",
        "-delete",
        "-fls",
        "-fprint",
        "-fprint0",
        "-fprintf",
    }
)
GREP_SHORT_FLAGS = frozenset("EFGHILPachilnoqsvwx")
RG_SHORT_FLAGS = (GREP_SHORT_FLAGS - {"E"}) | {"S"}
GREP_LONG_FLAGS = frozenset(
    {
        "--basic-regexp",
        "--extended-regexp",
        "--fixed-strings",
        "--perl-regexp",
        "--count",
        "--files-with-matches",
        "--files-without-match",
        "--quiet",
        "--silent",
        "--ignore-case",
        "--line-number",
        "--no-line-number",
        "--invert-match",
        "--with-filename",
        "--no-filename",
        "--only-matching",
        "--no-messages",
        "--text",
        "--word-regexp",
        "--line-regexp",
        "--line-buffered",
    }
)
GREP_LONG_COUNTS = frozenset(
    {"--after-context", "--before-context", "--context", "--max-count"}
)
GREP_FILE_FILTER_FLAGS = frozenset(
    {"--include", "--exclude", "--exclude-dir", "--label"}
)
GREP_KEY_FLAGS = frozenset(
    {
        "-E",
        "-G",
        "-H",
        "-I",
        "-P",
        "-e",
        "-h",
        "-i",
        "-m",
        "-n",
        "-o",
        "-s",
        "-w",
        "-x",
        "--basic-regexp",
        "--extended-regexp",
        "--perl-regexp",
        "--regexp",
        "--max-count",
        "--ignore-case",
        "--line-number",
        "--no-line-number",
        "--with-filename",
        "--no-filename",
        "--only-matching",
        "--no-messages",
        "--word-regexp",
        "--line-regexp",
        "--color=never",
    }
)
GREP_COUNT_FLAGS = frozenset(
    {
        "-c",
        "-l",
        "-q",
        "--count",
        "--files-with-matches",
        "--files-without-match",
        "--quiet",
        "--silent",
    }
)
GREP_CONTEXT_FLAGS = frozenset(
    {"-A", "-B", "-C", "--after-context", "--before-context", "--context"}
)
KEY_NAME_SEQUENCE = (
    r"(?:[A-Za-z0-9_]|\[(?:A-Z|a-z|0-9|\[:(?:alpha|alnum):\]|[A-Za-z0-9_])+\][*+?]?)+"
)
KEY_NAME_PATTERN = re.compile(
    rf"\^(?:{KEY_NAME_SEQUENCE}|\({KEY_NAME_SEQUENCE}\)"
    r"|\([A-Za-z_][A-Za-z0-9_]*(?:\|[A-Za-z_][A-Za-z0-9_]*)+\))="
)
PLAIN_SHELL_VAR = re.compile(r"\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\})")
# Names a glob token is tried against: if `.env*`, `*.env` or `.e?v.local` could match one of these,
# the token counts as a protected path. Template names (.env.example) are left out on purpose.
DOTENV_SAMPLE_NAMES = (
    ".env",
    ".env.local",
    ".env.dev",
    ".env.development",
    ".env.development.local",
    ".env.prod",
    ".env.production",
    ".env.production.local",
    ".env.staging",
    ".env.test",
    ".env.test.local",
    ".dev.env",
    ".prod.env",
    ".local.env",
    ".test.env",
    "dev.env",
    "prod.env",
    "production.env",
    "staging.env",
    "local.env",
    "secret.env",
    "secrets.env",
)
BRACE_EXPANSION_LIMIT = 64


def recovery_sentinel():
    override = os.environ.get("DOTENV_READ_GATE_SENTINEL")
    home = os.environ.get("HOME")
    if override is None and home and os.path.isabs(home):
        default_path = os.path.join(home, DEFAULT_SENTINEL)
        if os.path.normpath(default_path) == default_path:
            return default_path
    from pathlib import Path

    return Path("~/" + DEFAULT_SENTINEL if override is None else override).expanduser()


def sentinel_exists(sentinel):
    if sys.version_info >= (3, 13):
        return os.path.exists(sentinel)
    try:
        os.stat(sentinel)
    except (FileNotFoundError, ValueError):
        return False
    except OSError as error:
        from errno import EBADF, ELOOP, ENOTDIR

        # Match Python 3.9 Path.exists() POSIX suppression set.
        if error.errno in (EBADF, ELOOP, ENOTDIR):
            return False
        raise
    return True


def append_audit(session_id: str, tool_name: str, target: str) -> None:
    import stat
    import time
    from pathlib import Path

    audit_path = Path(
        os.environ.get(
            "DOTENV_READ_GATE_AUDIT",
            str(Path.home() / ".local/state/agent-hooks/dotenv-read-audit.jsonl"),
        )
    ).expanduser()
    row = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "session": re.sub(CONTROL_BIDI, "", str(session_id or ""))[:128],
        "tool": re.sub(CONTROL_BIDI, "", str(tool_name or ""))[:32],
        "outcome": "deny",
        "target": re.sub(CONTROL_BIDI, "", str(target or ""))[:256],
    }
    try:
        audit_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        parent_info = audit_path.parent.lstat()
        if not stat.S_ISDIR(parent_info.st_mode) or parent_info.st_uid != os.getuid():
            return
        fd = os.open(
            audit_path,
            os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
            0o600,
        )
        with os.fdopen(fd, "a", encoding="utf-8") as handle:
            info = os.fstat(handle.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.getuid()
                or info.st_nlink != 1
                or info.st_size > LOG_LIMIT
            ):
                return
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    except OSError:
        return


def hook_deny(
    reason: str, session_id: str = "", tool_name: str = "", target: str = ""
) -> None:
    if tool_name or target:
        append_audit(session_id, tool_name, target)
    clean_reason = re.sub(CONTROL_BIDI, "", reason)
    print(
        json.dumps(
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": clean_reason,
                }
            },
            ensure_ascii=False,
        )
    )


def hook_ask(reason: str) -> None:
    clean_reason = re.sub(CONTROL_BIDI, "", reason)
    print(
        json.dumps(
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "ask",
                    "permissionDecisionReason": clean_reason,
                }
            },
            ensure_ascii=False,
        )
    )


# varlock (https://varlock.dev) keeps secrets out of .env: .env.schema describes the
# variables and plugins resolve sensitive values at run time. These subcommands print
# a resolved sensitive value in plaintext (checked against varlock 1.x with a fake
# secret): `load` with a machine format and no --agent, `printenv`, `reveal`. `load`
# (pretty), `load --agent`, `explain` and output of `run` are redacted by varlock.
VARLOCK_PLAIN_FORMATS = {"json", "env", "shell", "json-full"}
# Words that may come before varlock in a stage: package runners and their subcommands,
# wrappers, shell keywords. Options are skipped; the ones listed take a value.
VARLOCK_RUNNERS = {"npx", "bunx", "pnpx", "aubx", "npm", "pnpm", "yarn", "bun", "aube"}
VARLOCK_PREFIX_WORDS = VARLOCK_RUNNERS | {
    "exec",
    "x",
    "dlx",
    "run",
    "--",
    "command",
    "builtin",
    "noglob",
    "nohup",
    "env",
    "time",
    "timeout",
    "gtimeout",
    "nice",
    "sudo",
    "xargs",
    "mise",
    "workspace",
    "do",
    "then",
    "else",
    "elif",
    "if",
    "while",
    "until",
    "!",
    "{",
}
VARLOCK_VALUE_OPTIONS = {
    "--filter",
    "-F",
    "-C",
    "--dir",
    "--cwd",
    "--prefix",
    "-n",
    "-u",
    "-s",
    "-k",
    "--package",
    "-p",
}
# Words after which the next word is a value, not the program (`yarn workspace web`,
# `timeout 5`).
VARLOCK_VALUE_WORDS = {"workspace", "timeout", "gtimeout"}
SHELLS = {"sh", "bash", "zsh", "dash", "ksh"}
# The login shell by variable (`$SHELL -c '…'`); shlex leaves the name unexpanded.
SHELL_VARIABLES = {"$SHELL", "${SHELL}"}
# Commands that print the environment varlock run injects. varlock also redacts their
# verbatim output; asking keeps the plaintext path explicit (the plan the user chose).
ENV_PRINTERS = {"printenv", "env"}
SUBSTITUTION = re.compile(r"(?<!\\)[$<>]\(([^()]*)\)|(?<!\\)`([^`]*?)(?<!\\)`")


def stage_words(stage: str) -> list[str] | None:
    """shlex words of a stage without whitespace-only tokens, or None when it does not
    parse."""
    try:
        words = shlex.split(stage, comments=False, posix=True)
    except ValueError:
        return None
    return [w for w in words if w.strip()]


def varlock_words(stage: str) -> list[str] | None:
    """The words after `varlock` in a pipeline stage (`varlock load -f json` gives
    ["load", "-f", "json"]), past assignments, wrappers, package runners with their
    options, and shell keywords; None when the stage does not run varlock."""
    words = stage_words(stage)
    if words is None:
        return ["?"] if "varlock" in stage else None
    index, skip_value = 0, False
    while index < len(words):
        word = words[index].lstrip("({!")
        index += 1
        if skip_value:
            skip_value = False
            continue
        if not word:
            continue
        name = os.path.basename(word)
        if name == "varlock" or re.fullmatch(r"varlock@[^/]+", name):
            return words[index:]
        if re.match(r"^[A-Za-z_]\w*=", word):
            continue
        if word.startswith("-"):
            skip_value = word in VARLOCK_VALUE_OPTIONS
            continue
        if name in VARLOCK_PREFIX_WORDS:
            skip_value = name in VARLOCK_VALUE_WORDS
            continue
        if re.fullmatch(r"\d+(\.\d+)?[smhd]?", word):
            # A duration or count (`timeout -k 5 30 varlock …`).
            continue
        return None
    return None


def shell_strings(stage: str) -> list[str]:
    """The -c strings a stage hands to a shell (`bash -c 'varlock printenv X'`)."""
    words = stage_words(stage) or []
    found = []
    for index, word in enumerate(words):
        # eval after wrappers or keywords (`time eval "…"`) runs its arguments too.
        name = os.path.basename(word.lstrip("({!"))
        if name == "eval":
            found.append(" ".join(words[index + 1 :]))
            break
        if not (word.startswith("-") or name in VARLOCK_PREFIX_WORDS or "=" in word):
            break
    for index, word in enumerate(words[:-1]):
        bare = word.lstrip("({")
        if os.path.basename(bare) in SHELLS or bare in SHELL_VARIABLES:
            later = index + 1
            while later < len(words) - 1:
                option = words[later]
                if not option.startswith("-"):
                    break
                # A short cluster holding c (`-c`, `-ec`); long options (`--norc`) never.
                if not option.startswith("--") and "c" in option[1:]:
                    found.append(words[later + 1])
                    break
                # -o pipefail, -euo pipefail: a cluster ending in o takes a value.
                later += 2 if option.endswith("o") and not option.startswith("--") else 1
    return found


def varlock_reason(args: list[str]) -> str | None:
    """Why a varlock call needs the user, or None when its output stays redacted."""
    if args == ["?"]:
        return "無法解析的 varlock 指令"
    rest = [a for a in args if a]
    own = rest[: rest.index("--")] if "--" in rest else rest
    if "-h" in own or "--help" in own:
        return None
    sub = next((a for a in rest if not a.startswith("-")), None)
    if sub in {"printenv", "reveal"}:
        return f"varlock {sub} 會以明文印出 sensitive 變數"
    if sub == "load":
        if "--agent" in rest:
            return None
        for index, arg in enumerate(rest):
            value = None
            if arg in {"-f", "--format"} and index + 1 < len(rest):
                value = rest[index + 1]
            elif arg.startswith("--format="):
                value = arg.partition("=")[2]
            elif arg.startswith("-f") and not arg.startswith("--") and len(arg) > 2:
                # -fjson and -f=json
                value = arg[2:].lstrip("=")
            if value is not None and value in VARLOCK_PLAIN_FORMATS:
                return f"varlock load --format {value} 會以明文印出 sensitive 變數（改用 varlock load --agent）"
        return None
    if sub == "run":
        if "--no-redact-stdout" in rest:
            return "varlock run --no-redact-stdout 會讓子程序的輸出不遮蔽 sensitive 值"
        tail = rest[rest.index("--") + 1 :] if "--" in rest else rest[rest.index("run") + 1 :]
        launched = [t for t in tail if not re.match(r"^[A-Za-z_]\w*=", t)]
        if not launched:
            return None
        program = os.path.basename(launched[0])
        operands = [t for t in launched[1:] if not t.startswith("-")]
        if program == "printenv" or (program == "env" and not operands):
            return f"varlock run -- {program} 會印出注入的環境變數（含 sensitive 值）"
    return None


TEXT_HEREDOC = re.compile(
    r"(?P<cmd>(?:^|[\s;&|(`])(?:cat|git|gh|tee)\b[^\n;&|]*?)<<-?\s*(?P<q>['\"])(?P<delim>\w+)(?P=q)"
    r"(?P<rest>[^\n|]*)\n(?P<body>.*?)\n[ \t]*(?P=delim)[ \t]*(?=\n|\)|$)",
    re.S,
)
# Command position: the start of a line or a stage, past wrappers (`exec $SHELL`).
# The & of a redirect (`2>&1`, `>&2`) separates nothing.
_CMD_POS = r"(?:^|(?<=[\n;|(`])|(?<=[^<>]&))[ \t]*(?:(?:exec|env|command|nohup|time|sudo)[ \t]+)*"
# Words in command position, each optionally sourced with `.` (one scan for all names).
COMMAND_WORD = re.compile(_CMD_POS + r"(?:\.[ \t]+)?(?P<word>[^\s;&|<>()`\"']+)", re.M)
# A shell named by a relative or home path, or by $SHELL. Elsewhere such a word is a
# directory or text (`git add completions/bash`, `cd ~/dotfiles/zsh`,
# `echo "shell is $SHELL"`), so it counts only in command position or before an option
# or a redirect.
_PATH_OR_VAR_SHELL = r"\"?(?:[^\s;&|()`\"]*/(?:sh|bash|zsh|dash|ksh)|\$\{?SHELL\}?)\"?"
# A shell, eval or source: a bare name or an absolute path anywhere, or the forms above.
SHELL_RUNNER = re.compile(
    r"(?:^|[\s;&|(`\"])(?:/[^\s;&|()`\"]*/)?(?:eval|source|sh|bash|zsh|dash|ksh)(?=\s|$|<|\)|\")"
    r"|" + _CMD_POS + _PATH_OR_VAR_SHELL + r"(?=\s|$|<|\))"
    r"|(?<=[\s;&|(`])" + _PATH_OR_VAR_SHELL + r"(?=[ \t]+-|[ \t]*<)",
    re.M,
)
# The word after a shell or source when it names a script file (`source .venv/bin/activate`,
# `bash scripts/setup.sh`): it reads that file, not text from this command, unless the
# same command writes that file (runs_command_text checks).
SCRIPT_OPERAND = re.compile(r"[ \t]+(?!-|/dev/(?:stdin|fd/))(?P<file>[\w./~][^\s;&|<>()`$\"'\\]*)(?=[\s;&|)]|$)")
# Files a command writes: `> x.sh`, `>> x.sh`, `tee [-a] x.sh`.
WRITTEN_FILE = re.compile(r"(?:>>?|\btee(?:[ \t]+-\w+)*)[ \t]*['\"]?(?P<file>[^\s;&|<>'\"()]+)")
ANY_HEREDOC = re.compile(
    r"(?<!<)<<(?!<)-?\s*(?P<q>['\"]?)(?P<delim>[A-Za-z_]\w*)(?P=q)[^\n]*\n(?P<body>.*?)"
    r"\n[ \t]*(?P=delim)[ \t]*(?=\n|\)|$)",
    re.S,
)


def scan_quoting(
    text: str, inert_double: bool, heredoc: bool = False
) -> tuple[str, list[str]] | None:
    """(masked, substitutions) for `text`, or None when the quoting is unclear (an
    unclosed quote or substitution): the caller then trusts no quoted text.

    masked is `text` with comments, single-quoted and ANSI-C `$'…'` strings blanked, and
    with inert_double also double-quoted strings holding no `$` or backtick
    (`--title "fix bash completion"`). substitutions are the bodies of the outermost
    `$(…)`, `<(…)`, `>(…)` and backticks, however deeply they nest parentheses or quotes.
    One scanner follows escapes, nesting inside double quotes and the `x)` patterns of a
    case inside `$(…)`, so a `'` that is not a quote (`# don't`, `don\\'t`, `it's` in a
    heredoc body) pairs with nothing. Heredoc bodies are kept as written; their
    substitutions are listed too, scanned with heredoc=True, where quotes are plain
    characters (an unquoted body expands them; a quoted one may be fed to a shell)."""
    kept: list[str] = []

    def keep(match):
        kept.append(match.group("body"))
        return match.group(0).replace(match.group("body"), f"\x00{len(kept) - 1}\x00", 1)

    def restore(part: str) -> str:
        for number, body in enumerate(kept):
            part = part.replace(f"\x00{number}\x00", body, 1)
        return part

    text = ANY_HEREDOC.sub(keep, text)
    out = list(text)
    bodies: list[str] = []
    # Frames: [kind, start, dynamic, depth, open cases]; kind is top, dq (double quotes),
    # hd (a heredoc body: like dq, but `"` is a plain character), sub ($(…), <(…), >(…))
    # or bt (backticks).
    stack: list[list] = [["top", 0, False, 0, 0]]
    if heredoc:
        stack.append(["hd", 0, False, 0, 0])

    def close(frame: list, end: int) -> None:
        stack.pop()
        if not any(f[0] in ("sub", "bt") for f in stack):
            bodies.append(restore(text[frame[1] + (1 if frame[0] == "bt" else 2) : end]))

    def word_at(index: int, word: str, start: int) -> bool:
        """`word` at `index` in command position: after `start` (the frame's opening),
        a separator or a keyword, so `grep -c case` and `case-insensitive` do not count."""
        after = text[index + len(word) : index + len(word) + 1] or " "
        if not text.startswith(word, index) or after.isalnum() or after in "_-":
            return False
        # A bounded look back: a long frame full of `…case` words must stay linear.
        before = text[max(start, index - 40) : index].rstrip(" \t")
        return not before or before[-1] in ";&|(\n" or bool(
            re.search(r"(?:^|\s)(?:then|do|else|!|\{)$", before)
        )

    index, escaped_until = 0, -1
    while index < len(text):
        char, frame = text[index], stack[-1]
        kind = frame[0]
        if char == "\\":
            index += 2
            escaped_until = index
            continue
        if kind in ("dq", "hd"):
            if char == '"' and kind == "dq":
                stack.pop()
                if inert_double and not frame[2]:
                    out[frame[1] : index + 1] = " " * (index + 1 - frame[1])
            elif char == "$":
                frame[2] = True
                if text.startswith("$(", index):
                    stack.append(["sub", index, False, 0, 0])
                    index += 1
            elif char == "`":
                frame[2] = True
                stack.append(["bt", index, False, 0, 0])
            elif kind == "hd" and char in "<>" and text.startswith("(", index + 1):
                # A body fed to a shell runs its process substitutions.
                stack.append(["sub", index, False, 0, 0])
                index += 1
            index += 1
            continue
        if (
            char == "#"
            and index != escaped_until
            and (index == 0 or text[index - 1].isspace() or text[index - 1] in ";&|")
        ):
            end = text.find("\n", index)
            end = len(text) if end == -1 else end
            out[index:end] = " " * (end - index)
            index = end
            continue
        if char == "'" or text.startswith("$'", index):
            ansi = char == "$"
            end = index + (2 if ansi else 1)
            while end < len(text) and text[end] != "'":
                end += 2 if ansi and text[end] == "\\" else 1
            if end >= len(text):
                return None
            out[index : end + 1] = " " * (end + 1 - index)
            index = end + 1
            continue
        if char == '"':
            stack.append(["dq", index, False, 0, 0])
        elif char in "$<>" and text.startswith("(", index + 1):
            stack.append(["sub", index, False, 0, 0])
            index += 1
        elif char == "`":
            if kind == "bt":
                close(frame, index)
            else:
                stack.append(["bt", index, False, 0, 0])
        elif kind == "sub" and word_at(index, "case", frame[1] + 2):
            frame[4] += 1
        elif kind == "sub" and frame[4] and word_at(index, "esac", frame[1] + 2):
            frame[4] -= 1
        elif kind == "sub" and char == "(":
            frame[3] += 1
        elif kind == "sub" and char == ")":
            if frame[3]:
                frame[3] -= 1
            elif not frame[4]:
                close(frame, index)
            # Inside a case, a bare `)` ends a pattern (`x)`), not the substitution.
        index += 1
    if len(stack) > (2 if heredoc else 1):
        return None
    for body in kept:
        scanned = scan_quoting(body, inert_double=False, heredoc=True)
        if scanned is not None:
            bodies.extend(scanned[1])
        else:
            # An unpaired `<(` in a body (`print("a <(b")`) leaves this command's own
            # quoting clear; the body's substitutions fall back to the regex.
            bodies.extend(
                m.group(1) if m.group(1) is not None else m.group(2)
                for m in SUBSTITUTION.finditer(body)
            )
    return restore("".join(out)), bodies


def masked_text(text: str, inert_double: bool) -> str | None:
    """scan_quoting's masked text, or None when the quoting is unclear."""
    scanned = scan_quoting(text, inert_double)
    return None if scanned is None else scanned[0]


def runs_command_text(masked: str, command: str) -> bool:
    """True when a shell, eval or source in `masked` could run text from this command:
    it reads stdin, a -c string, a substitution or a quoted word. A shell or source that
    names a script file (`source .venv/bin/activate`) runs that file instead, unless
    `command` also writes a file of that name (`cat > x.sh <<'EOF' … bash x.sh`)."""
    # Digit-only targets are file descriptors or text (`2>&1`, `retry when count > 1`).
    written = {
        os.path.basename(m.group("file"))
        for m in WRITTEN_FILE.finditer(command)
        if not m.group("file").startswith("/dev/") and not m.group("file").isdigit()
    }
    if written:
        for match in COMMAND_WORD.finditer(masked):
            # The written file run directly (`chmod +x x.sh && ./x.sh`, `. ./x.sh`). A bare
            # name without a dot is a command (`git diff > patch; patch -p1 < patch`); a
            # variable (`cat > $f …; $f`) is the file.
            word = match.group("word")
            name = os.path.basename(word)
            if name in written and ("/" in word or "." in name or word.startswith("$")):
                return True
    for match in SHELL_RUNNER.finditer(masked):
        operand = SCRIPT_OPERAND.match(masked, match.end())
        if (
            operand is None
            or match.group(0).rstrip().endswith("eval")
            or os.path.basename(operand.group("file")) in written
        ):
            return True
    return False


def without_literal_text(command: str) -> tuple[str, bool]:
    """(command, literal_ok): bodies of quoted-delimiter heredocs owned by cat, git or gh
    (`git commit -m "$(cat <<'EOF' … EOF)"`) blanked, since the shell never runs them.
    Nothing is blanked, and literal_ok turns False for nested text too, when the rest of
    the command could run such text: a shell, eval or source anywhere outside the
    blanked bodies (`eval "$(cat <<'EOF' …)"`, `cat <<'EOF' | bash`, `bash -c "$(…)"`),
    or quoting too unclear to tell."""
    stripped = TEXT_HEREDOC.sub(lambda m: m.group(0).replace(m.group("body"), ""), command)
    # A runner word inside an inert quoted string (a PR title, a commit subject), a
    # comment or a path (`git add bash/`) runs nothing.
    masked = masked_text(stripped, inert_double=True)
    # Written files come from the command with text heredoc bodies blanked, so a `> git`
    # in a commit message names no file.
    if masked is None or runs_command_text(masked, stripped):
        return command, False
    return stripped, True


def substitutions(text: str) -> list[str]:
    """Bodies of the outermost substitutions in `text`. When the quoting is unclear,
    every `$(…)`, `<(…)`, `>(…)` and backtick span without nested parentheses, even in
    single quotes or comments."""
    scanned = scan_quoting(text, inert_double=False)
    if scanned is not None:
        return scanned[1]
    return [m.group(1) if m.group(1) is not None else m.group(2) for m in SUBSTITUTION.finditer(text)]


def check_varlock_command(
    command: str, depth: int = 0, literal_ok: bool = True, deferred: bool = False
) -> str | None:
    """The reason to ask for a varlock call that prints resolved secrets, else None.
    Heredoc text that only documents a command is skipped; `$(…)`, backticks and a
    shell's -c string are checked too."""
    # Cheap prefilter first: the heredoc scans below are slow on large bodies. It also
    # covers _VARLOCK_REDACT_STDOUT, whose name contains "varlock".
    if "varlock" not in command.lower():
        return None
    command = strip_safe_text_heredoc(command)
    if literal_ok:
        command, literal_ok = without_literal_text(command)
    # Checked before the varlock prefilter: `_VARLOCK_REDACT_STDOUT=false npm run show`
    # turns redaction off for a varlock run inside the script.
    if re.search(r"_VARLOCK_REDACT_STDOUT\s*=\s*['\"]?(false|0)\b", command, re.I):
        return "_VARLOCK_REDACT_STDOUT 關閉了 varlock run 的輸出遮蔽"
    if "varlock" not in command.lower():
        return None
    if depth > 5:
        return "含 varlock 的指令巢狀太深"
    scan = command
    if deferred or not literal_ok:
        # Text another shell runs (a -c string, a heredoc fed to bash) expands `\$(…)`
        # and \`…\` itself: the escape only delays them. `\\$(…)` already expands here.
        scan = re.sub(r"(?<!\\)((?:\\\\)*)\\([$`])", r"\1\2", scan)
    for inner in substitutions(scan):
        reason = check_varlock_command(inner, depth + 1, literal_ok)
        if reason:
            return reason
    clauses = split_top_level_clauses(command)
    if clauses is None:
        return "無法解析含 varlock 的指令"
    for clause in clauses:
        stages = split_top_level_pipes(clause)
        if stages is None:
            return "無法解析含 varlock 的指令"
        for stage in stages:
            for code in shell_strings(stage):
                reason = check_varlock_command(code, depth + 1, literal_ok, True)
                if reason:
                    return reason
            args = varlock_words(stage)
            if args is None:
                continue
            reason = varlock_reason(args)
            if reason:
                return reason
    return None


def _expand_braces(text: str, limit: int = BRACE_EXPANSION_LIMIT) -> list[str]:
    """Expand bash-style `{a,b}` groups (not `${…}`), capped at `limit` results."""
    depth = 0
    start = -1
    comma = False
    for idx, ch in enumerate(text):
        if ch == "{" and (idx == 0 or text[idx - 1] != "$"):
            if depth == 0:
                start = idx
                comma = False
            depth += 1
        elif ch == "{":
            depth += 1 if depth else 0
        elif ch == "}" and depth:
            depth -= 1
            if depth == 0 and start >= 0:
                if not comma:
                    start = -1
                    continue
                body = text[start + 1 : idx]
                alternatives: list[str] = []
                buf: list[str] = []
                inner = 0
                for body_ch in body:
                    if body_ch == "{":
                        inner += 1
                    elif body_ch == "}":
                        inner -= 1
                    if body_ch == "," and inner == 0:
                        alternatives.append("".join(buf))
                        buf = []
                    else:
                        buf.append(body_ch)
                alternatives.append("".join(buf))
                results: list[str] = []
                for alt in alternatives:
                    for expanded in _expand_braces(
                        text[:start] + alt + text[idx + 1 :], limit
                    ):
                        results.append(expanded)
                        if len(results) >= limit:
                            return results
                return results
        elif ch == "," and depth == 1:
            comma = True
    return [text]


def _glob_matches_dotenv(base: str) -> bool:
    """A basename with `*?[` is protected when it could match a typical secret dotenv name."""
    from fnmatch import fnmatchcase

    if "env" not in base:
        return False
    return any(fnmatchcase(name, base) for name in DOTENV_SAMPLE_NAMES)


def is_protected_dotenv_path(raw_path: str) -> bool:
    if not raw_path or not isinstance(raw_path, str):
        return False
    cleaned = re.sub(CONTROL_BIDI, "", raw_path).strip().strip("'\"`").rstrip("/")
    if not cleaned:
        return False
    if "{" in cleaned:
        expansions = _expand_braces(cleaned)
        if expansions != [cleaned] and any(
            is_protected_dotenv_path(alt) for alt in expansions
        ):
            return True
    base = os.path.basename(cleaned).lower()
    # A glob is never weaker than its literal spelling (`.env.x*` stays protected); it is also
    # protected when it could match a typical secret name (`*.env`, `.env*`, `.e?v.local`).
    if any(ch in base for ch in "*?[") and _glob_matches_dotenv(base):
        return True
    if ".env" not in base or base.endswith(SAFE_SUFFIXES):
        return False
    if base == ".env" or base.startswith(".env."):
        return True
    if re.fullmatch(r"\.[a-z0-9_-]+\.env(?:\.[a-z0-9_-]+)?", base):
        return True
    if re.fullmatch(  # noqa: SIM103 - upstream shape
        r"(?:dev|prod|production|staging|local|secret|secrets)\.env(?:\.[a-z0-9_-]+)?",
        base,
    ):
        return True
    return False


def strip_safe_text_heredoc(command: str) -> str:
    if "<<" not in command:
        return command
    lines = command.splitlines(keepends=True)
    out = lines.copy()
    opener = re.compile(SAFE_TEXT_HEREDOC_OPENER)
    idx = 0
    while idx < len(lines):
        m = opener.match(lines[idx].rstrip("\r\n"))
        if not m:
            idx += 1
            continue
        prefix = m.group("prefix")
        suffix = (m.group("suffix") or "").strip()
        last_clause = re.split(r"(?:&&|\|\||;)", prefix)[-1].strip()
        if "$(" in last_clause or "`" in last_clause or "|" in last_clause:
            idx += 1
            continue
        if "$(" in suffix or "`" in suffix or "|" in suffix:
            idx += 1
            continue
        cmd_m = re.match(SAFE_HEREDOC_CMD, last_clause)
        if not cmd_m:
            idx += 1
            continue
        dest = cmd_m.group("dest")
        if dest is None and suffix:
            suf_m = re.match(r"^>>?\s*([^\s;&|<>]+)$", suffix)
            dest = suf_m.group(1) if suf_m else None
        is_cat_or_tee = bool(re.match(r"^\s*(?:cat|tee)\b", last_clause))
        if is_cat_or_tee:
            if dest is None:
                idx += 1
                continue
            clean_dest = dest.strip("'\"")
            if is_protected_dotenv_path(clean_dest) or not clean_dest.lower().endswith(
                (".md", ".txt")
            ):
                idx += 1
                continue
        elif suffix:
            idx += 1
            continue
        delimiter = m.group("delimiter")
        strip_tabs = bool(m.group("strip_tabs"))
        term_idx = None
        for cand_idx in range(idx + 1, len(lines)):
            cand = lines[cand_idx].rstrip("\r\n")
            if strip_tabs:
                cand = cand.lstrip("\t")
            if cand == delimiter:
                term_idx = cand_idx
                break
        if term_idx is None:
            return command
        for body_idx in range(idx + 1, term_idx):
            out[body_idx] = "\n" if out[body_idx].endswith(("\n", "\r")) else ""
        idx = term_idx + 1
    return "".join(out)


def extract_dotenv_tokens(text: str) -> list[str]:
    # Control and bidi characters can form a match when removed from a token.
    if text.isprintable() and ".env" not in text.lower():
        return []
    tokens = re.findall(
        r'[^\s;&|()<>`"\'=，。、；：！？（）「」『』【】〔〕《》—]+', text
    )
    cleaned_tokens = [tok.rstrip(".,:;!?") for tok in tokens]
    return [tok for tok in cleaned_tokens if tok and is_protected_dotenv_path(tok)]


def strip_benign_stderr_redirects(text: str) -> str:
    return re.sub(STDERR_REDIRECT, " ", text).strip()


def split_top_level_pipes(clause: str) -> list[str] | None:
    parts: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    escaped = False
    i = 0
    while i < len(clause):
        ch = clause[i]
        if escaped:
            buf.append(ch)
            escaped = False
            i += 1
            continue
        if ch == "\\" and quote != "'":
            buf.append(ch)
            escaped = True
            i += 1
            continue
        if quote is not None:
            if ch == quote:
                quote = None
            buf.append(ch)
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch == "|":
            parts.append("".join(buf).strip())
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    if quote is not None or escaped:
        return None
    parts.append("".join(buf).strip())
    return parts


def split_top_level_clauses(command: str) -> list[str] | None:
    clauses: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    escaped = False
    word_start = True
    comments_supported = True
    i = 0
    while i < len(command):
        ch = command[i]
        if escaped:
            buf.append(ch)
            escaped = False
            if ch == "\n":
                comments_supported = False
            else:
                word_start = False
            i += 1
            continue
        if ch == "\\" and quote != "'":
            buf.append(ch)
            escaped = True
            i += 1
            continue
        if quote is not None:
            if ch == quote:
                quote = None
            elif quote == '"' and (
                ch == "`" or command.startswith(("$(", "${", "$["), i)
            ):
                comments_supported = False
            buf.append(ch)
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            word_start = False
            buf.append(ch)
            i += 1
            continue
        if ch == "#" and word_start and comments_supported:
            i = command.find("\n", i)
            if i < 0:
                break
            continue
        pair = command[i : i + 2]
        # Contexts this scanner does not parse may give # a different meaning.
        if ch in "(`" or pair in ("<<", "${", "$[", "$'"):
            comments_supported = False
        if pair in (">&", "&>", "<&", "|&"):
            buf.append(pair)
            word_start = True
            i += 2
            continue
        if pair in ("&&", "||") or ch in (";", "\n", "&"):
            seg = "".join(buf).strip()
            if seg:
                clauses.append(seg)
            buf = []
            word_start = True
            i += 2 if pair in ("&&", "||") else 1
            continue
        buf.append(ch)
        word_start = ch in " \t|<>"
        i += 1
    if quote is not None or escaped:
        return None
    tail = "".join(buf).strip()
    if tail:
        clauses.append(tail)
    return clauses


def has_unquoted_shell_meta(
    text: str, allow_subshell: bool = False, allow_redirects: bool = False
) -> bool:
    """Unquoted `<`, `>`, backtick or `$(`; allow_redirects lets plain `<`/`>` file
    redirects through but never `<(`/`>(` process substitution."""
    quote: str | None = None
    escaped = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if ch == "\\" and quote != "'":
            escaped = True
            i += 1
            continue
        if quote == "'":
            if ch == "'":
                quote = None
            i += 1
            continue
        if quote == '"':
            if ch == '"':
                quote = None
            elif (
                ch == "`"
                or not allow_subshell
                and ch == "$"
                and i + 1 < n
                and text[i + 1] == "("
            ):
                return True
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            i += 1
            continue
        if ch in ("<", ">") and allow_redirects:
            if i + 1 < n and text[i + 1] == "(":
                return True
            i += 1
            continue
        if ch in ("<", ">", "`"):
            return True
        if not allow_subshell and ch == "$" and i + 1 < n and text[i + 1] == "(":
            return True
        i += 1
    return quote is not None or escaped


def _parse_grep_args(
    tokens: list[str], start_idx: int
) -> tuple[list[str], list[str], set[str]] | None:
    """回傳 (patterns, file_targets, flags)，只辨識參數數量已知的選項。"""
    ripgrep = os.path.basename(tokens[start_idx - 1]) == "rg"
    short_flags = RG_SHORT_FLAGS if ripgrep else GREP_SHORT_FLAGS
    patterns: list[str] = []
    positionals: list[str] = []
    flags: set[str] = set()
    args = iter(tokens[start_idx:])
    for tok in args:
        if tok == "--":
            positionals.extend(args)
            break
        if not tok.startswith("-") or tok == "-":
            positionals.append(tok)
            continue
        # grep 實作可能在第一個運算元就停止解析選項。
        if positionals:
            return None
        if tok.startswith("--"):
            flag, sep, value = tok.partition("=")
            if flag == "--color" or (flag == "--colour" and not ripgrep):
                if not sep and not ripgrep:
                    flags.add(flag)
                    continue
                choices = (
                    ("always", "auto", "never", "ansi")
                    if ripgrep
                    else ("always", "auto", "never")
                )
                when = value if sep else next(args, None)
                if when not in choices:
                    return None
                flags.add(f"--color={when}")
                continue
            flags.add(flag)
            if not sep and (
                flag in GREP_LONG_FLAGS or (ripgrep and flag == "--smart-case")
            ):
                continue
            if flag == "--binary-files" and not ripgrep:
                if (value if sep else next(args, None)) not in (
                    "binary",
                    "text",
                    "without-match",
                ):
                    return None
                continue
            if (
                flag == "--regexp"
                or flag in GREP_LONG_COUNTS
                or (flag in GREP_FILE_FILTER_FLAGS and not ripgrep)
            ):
                value = value if sep else next(args, None)
                if value is None or (
                    flag in GREP_LONG_COUNTS and not re.fullmatch(r"[0-9]+", value)
                ):
                    return None
                if flag == "--regexp":
                    patterns.append(value)
                continue
            return None
        for end, option in enumerate(tok[1:], start=2):
            flags.add(f"-{option}")
            if option in "eABCm":
                value = tok[end:] or next(args, None)
                if value is None or (
                    option != "e" and not re.fullmatch(r"[0-9]+", value)
                ):
                    return None
                if option == "e":
                    patterns.append(value)
                break
            if option not in short_flags:
                return None
    if patterns:
        return patterns, positionals, flags
    if positionals:
        return positionals[:1], positionals[1:], flags
    return None


def _is_stdin_only_sed(tokens: list[str], start_idx: int) -> bool:
    has_script_flag = False
    positionals: list[str] = []
    after_dd = False
    idx = start_idx
    while idx < len(tokens):
        tok = tokens[idx]
        if after_dd:
            positionals.append(tok)
            idx += 1
            continue
        if tok == "--":
            after_dd = True
            idx += 1
            continue
        if tok in ("-f", "--file", "-i", "--in-place"):
            return False
        if tok in ("-e", "--expression"):
            has_script_flag = True
            idx += 2
            continue
        if tok.startswith("--"):
            if tok.startswith(("--file=", "--in-place")):
                return False
            if tok.startswith("--expression="):
                has_script_flag = True
            idx += 1
            continue
        if tok.startswith("-") and len(tok) > 1:
            flags = tok[1:]
            if any(ch in flags for ch in ("f", "i")):
                return False
            if "e" in flags:
                has_script_flag = True
                if flags.endswith("e"):
                    idx += 2
                    continue
            idx += 1
            continue
        positionals.append(tok)
        idx += 1
    if has_script_flag:
        return len(positionals) == 0
    return len(positionals) == 1


def is_safe_stream_filter(stage: str) -> bool:
    import shlex

    clean = strip_benign_stderr_redirects(stage)
    if not clean or has_unquoted_shell_meta(clean):
        return False
    try:
        tokens = shlex.split(clean)
    except ValueError:
        return False
    if not tokens:
        return False
    idx = 0
    if tokens[idx] == "command":
        idx += 1
    if idx >= len(tokens):
        return False
    head = os.path.basename(tokens[idx])
    if head not in SAFE_STREAM_FILTER_HEADS:
        return False
    if not extract_dotenv_tokens(clean):
        return True
    # 下游若提及 .env 字樣，只放行「保證純讀 stdin、無輸入檔案參數」的 grep/egrep/rg/sed
    if head in ("grep", "egrep", "rg"):
        parsed = _parse_grep_args(tokens, idx + 1)
        return parsed is not None and not parsed[1]
    if head == "sed":
        return _is_stdin_only_sed(tokens, idx + 1)
    return False


def is_key_stripper_stage(stage: str) -> bool:
    clean = strip_benign_stderr_redirects(stage)
    if re.match(
        r'^cut\s+(?:-[s]\s+)?(?:-d\s*(?:=|\'=\'|"=")|-d=)\s*(?:-[s]\s+)?-f\s*1$',
        clean,
    ):
        return True
    if re.match(r'^awk\s+-F\s*(?:=|\'=\'|"=")\s+\'\{print\s+\$1\}\'$', clean):
        return True
    if re.match(r"^sed\s+(?:-E\s+)?\'s/=\.\*//\'$", clean):  # noqa: SIM103 - upstream shape
        return True
    return False


def is_safe_key_list_pipeline(clause: str) -> bool:
    import shlex

    clean_clause = strip_benign_stderr_redirects(clause)
    if any(ch in clean_clause for ch in ("`", "$(", "<", ">")):
        return False
    parts = split_top_level_pipes(clean_clause)
    if not parts or any(not p for p in parts):
        return False
    try:
        tokens = shlex.split(parts[0])
    except ValueError:
        return False
    idx = 1 if tokens and tokens[0] == "command" else 0
    if idx >= len(tokens):
        return False
    head = os.path.basename(tokens[idx])
    if head not in ("grep", "egrep", "rg"):
        return False
    parsed = _parse_grep_args(tokens, idx + 1)
    if parsed is None:
        return False
    patterns, targets, flags = parsed
    # 純 $NAME／${NAME} 視同字面路徑：值含空白或以 - 開頭屬刻意構造（threat model 不防），且 key-only 管線只印名字。
    # 其他展開（${x:-…}、$@、$1）、萬用字元與大括號展開可能變成多個檔或執行指令，仍拒絕。
    if any(
        any(ch in PLAIN_SHELL_VAR.sub("", target) for ch in "${*?[")
        for target in targets
    ):
        return False
    counts_or_files_only = flags & GREP_COUNT_FLAGS or (head != "rg" and "-L" in flags)
    if counts_or_files_only and not flags & GREP_CONTEXT_FLAGS:
        return all(is_safe_stream_filter(st) for st in parts[1:])
    if not flags <= GREP_KEY_FLAGS or not all(
        KEY_NAME_PATTERN.fullmatch(p) for p in patterns
    ):
        return False
    if flags & {"-o", "--only-matching"}:
        return all(is_safe_stream_filter(st) for st in parts[1:])
    return (
        len(parts) >= 2
        and is_key_stripper_stage(parts[1])
        and all(is_safe_stream_filter(st) for st in parts[2:])
    )


def is_safe_allowlist_grep(clause: str) -> bool:
    if "`" in clause or "$(" in clause or "<" in clause:
        return False
    if re.search(
        r"(?:^|\s)-(?:[A-Za-z]*[vABC][A-Za-z]*|-invert-match|-context|-after-context|-before-context)(?:\s|$)",
        clause,
    ):
        return False
    m = re.match(
        r'^(?:command\s+)?(?:grep|egrep|rg)\s+(?:-[EhIin]+\s+)*[\'"]\^\(?([A-Za-z0-9_|]+)\)?=[\'"]\s+([^\s|;&<>`]+)\s*$',
        clause.strip(),
    )
    if not m:
        return False
    keys = [k for k in m.group(1).split("|") if k]
    if not keys:
        return False
    for k in keys:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k):
            return False
        upper_k = k.upper()
        if any(frag in upper_k for frag in SENSITIVE_KEY_FRAGMENTS):
            return False
    return True


def is_safe_jq_json_clause(clause: str) -> bool:
    import shlex

    clean_clause = strip_benign_stderr_redirects(clause)
    if has_unquoted_shell_meta(clean_clause):
        return False
    parts = split_top_level_pipes(clean_clause)
    if not parts or any(not p for p in parts):
        return False
    try:
        tokens = shlex.split(parts[0])
    except ValueError:
        return False
    idx = 0
    if idx < len(tokens) and tokens[idx] == "command":
        idx += 1
    if idx >= len(tokens) or os.path.basename(tokens[idx]) != "jq":
        return False
    idx += 1
    positionals: list[str] = []
    after_dd = False
    while idx < len(tokens):
        tok = tokens[idx]
        if after_dd:
            positionals.append(tok)
            idx += 1
            continue
        if tok == "--":
            after_dd = True
            idx += 1
            continue
        if tok in (
            "-f",
            "--from-file",
            "--rawfile",
            "--slurpfile",
            "-R",
            "--raw-input",
        ):
            return False
        if tok in ("--arg", "--argjson"):
            idx += 3
            continue
        if tok in ("--indent",):
            idx += 2
            continue
        if tok.startswith("-"):
            if not tok.startswith("--") and any(ch in tok[1:] for ch in ("f", "R")):
                return False
            idx += 1
            continue
        positionals.append(tok)
        idx += 1
    if len(positionals) < 2:
        return False
    input_files = positionals[1:]
    if not all(
        not is_protected_dotenv_path(f) and f.lower().endswith((".json", ".jsonl"))
        for f in input_files
    ):
        return False
    return all(is_safe_stream_filter(st) for st in parts[1:])


def is_safe_grep_non_dotenv_targets(clause: str) -> bool:
    import shlex

    clean_clause = strip_benign_stderr_redirects(clause)
    if has_unquoted_shell_meta(clean_clause):
        return False
    parts = split_top_level_pipes(clean_clause)
    if not parts or any(not p for p in parts):
        return False
    try:
        tokens = shlex.split(parts[0])
    except ValueError:
        return False
    idx = 0
    while idx < len(tokens) and (
        tokens[idx] == "command" or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tokens[idx])
    ):
        idx += 1
    if idx >= len(tokens):
        return False
    head = os.path.basename(tokens[idx])
    if head not in ("grep", "egrep", "rg"):
        return False
    parsed = _parse_grep_args(tokens, idx + 1)
    if parsed is None or not parsed[1]:
        return False
    _, targets, _ = parsed
    for target in targets:
        if any(ch in target for ch in ("$", "*", "?", "[")):
            return False
        if is_protected_dotenv_path(target):
            return False
        base = os.path.basename(target.rstrip("/")).lower()
        if not base.endswith(SAFE_SUFFIXES):
            return False
    return all(is_safe_stream_filter(st) for st in parts[1:])


def is_safe_echo_clause(clause: str) -> bool:
    import shlex

    clean_clause = strip_benign_stderr_redirects(clause)
    # echo/printf never read a file: a redirect only says where their own text goes
    # (`echo '.env*' >> .gitignore`). $(…) is checked below; backticks and <(…) deny.
    if has_unquoted_shell_meta(clean_clause, allow_subshell=True, allow_redirects=True):
        return False
    parts = split_top_level_pipes(clean_clause)
    if not parts or any(not p for p in parts):
        return False
    first = parts[0]
    try:
        tokens = shlex.split(first)
    except ValueError:
        return False
    idx = 0
    while idx < len(tokens) and (
        tokens[idx] == "command" or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tokens[idx])
    ):
        idx += 1
    if idx >= len(tokens):
        return False
    head = os.path.basename(tokens[idx])
    if head not in ("echo", "printf"):
        return False
    if "$(" in first:
        inners: list[str] = []
        pos = 0
        while True:
            start = first.find("$(", pos)
            if start == -1:
                break
            depth = 1
            j = start + 2
            quote: str | None = None
            escaped = False
            while j < len(first) and depth > 0:
                ch = first[j]
                if escaped:
                    escaped = False
                    j += 1
                    continue
                if ch == "\\" and quote != "'":
                    escaped = True
                    j += 1
                    continue
                if quote is not None:
                    if ch == quote:
                        quote = None
                    j += 1
                    continue
                if ch in ("'", '"'):
                    quote = ch
                elif ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                j += 1
            if depth != 0:
                return False
            inner = first[start + 2 : j - 1].strip()
            if not inner or "$(" in inner or "`" in inner:
                return False
            inners.append(inner)
            pos = j
        for inner in inners:
            if not extract_dotenv_tokens(inner):
                continue
            sub_clauses = split_top_level_clauses(inner)
            if not sub_clauses:
                return False
            for sub in sub_clauses:
                if not extract_dotenv_tokens(sub):
                    continue
                if not (
                    is_safe_metadata_clause(sub)
                    or is_safe_key_list_pipeline(sub)
                    or is_safe_allowlist_grep(sub)
                    or is_safe_jq_json_clause(sub)
                    or is_safe_grep_non_dotenv_targets(sub)
                ):
                    return False
    return all(is_safe_stream_filter(st) for st in parts[1:])


def _is_metadata_only_git_diff(args: list[str]) -> bool:
    has_metadata_mode = False
    options = iter(args)
    for tok in options:
        if tok == "--":
            break
        if tok in GIT_DIFF_METADATA_FLAGS or re.fullmatch(
            r"--stat=\d+(?:,\d+){0,2}", tok
        ):
            has_metadata_mode = True
            continue
        flag, sep, value = tok.partition("=")
        if flag in GIT_DIFF_METADATA_VALUE_OPTIONS:
            if not re.fullmatch(
                GIT_DIFF_METADATA_VALUE_OPTIONS[flag],
                value if sep else next(options, ""),
            ):
                return False
            continue
        if tok in GIT_DIFF_METADATA_MODIFIERS or re.fullmatch(
            r"--relative=[A-Za-z0-9_./-]*", tok
        ):
            continue
        if tok.startswith("-") or any(ch in tok for ch in "${*?["):
            return False
    return has_metadata_mode


def is_safe_metadata_clause(clause: str) -> bool:
    import shlex

    clean_clause = strip_benign_stderr_redirects(clause)
    if has_unquoted_shell_meta(clean_clause):
        return False
    parts = split_top_level_pipes(clean_clause)
    if not parts or any(not p for p in parts):
        return False
    first = parts[0]
    downstream = parts[1:]
    if downstream and not all(is_safe_stream_filter(st) for st in downstream):
        return False
    try:
        tokens = shlex.split(first)
    except ValueError:
        return False
    if not tokens:
        return not downstream
    idx = 0
    while idx < len(tokens) and (
        tokens[idx] == "command" or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tokens[idx])
    ):
        idx += 1
    if idx >= len(tokens):
        return False
    head = os.path.basename(tokens[idx])
    rest = tokens[idx + 1 :]
    if head in METADATA_COMMANDS:
        if downstream and head not in ("ls", "stat", "wc", "file"):  # noqa: SIM103 - upstream shape
            return False
        return True
    if head == "find":
        if any(tok in FIND_UNSAFE_FLAGS for tok in rest):  # noqa: SIM103 - upstream shape
            return False
        return True
    if head in ("fd", "fdfind"):
        # Listing names is not reading contents; -x/-X/--exec(-batch) run a program on
        # each match, and any short cluster holding x or X counts as one.
        return not any(
            tok.startswith("--exec")
            or (
                tok.startswith("-")
                and not tok.startswith("--")
                and ("x" in tok or "X" in tok)
            )
            for tok in rest
        )
    if head == "cmp" and not downstream:
        return any(flag in rest for flag in ("-s", "--silent", "--quiet"))
    if head == "git":
        if any(token != "command" for token in tokens[:idx]):
            return False
        safe_diff_prefix = idx <= 1
        sub_idx = 0
        while sub_idx < len(rest) and rest[sub_idx].startswith("-"):
            flag = rest[sub_idx]
            if flag == "--config-env" or flag.startswith(("-c", "--config-env=")):
                return False
            if flag in ("-C", "--git-dir", "--work-tree"):
                sub_idx += 2
                continue
            if flag not in (
                "--no-pager",
                "-P",
                "--no-optional-locks",
            ) and not flag.startswith(("--git-dir=", "--work-tree=")):
                safe_diff_prefix = False
            sub_idx += 1
        if sub_idx >= len(rest):
            return False
        sub = rest[sub_idx]
        if sub in GIT_SAFE_SUBCOMMANDS:
            return True
        if sub == "diff" and safe_diff_prefix:
            return _is_metadata_only_git_diff(rest[sub_idx + 1 :])
    return False


EXCLUSION_VALUE = r"""(?:'[^']*'|"[^"]*"|[^\s'"|;&<>()`]+)"""
EXCLUSION_OPTIONS = (
    # grep/tar/rsync/fd --exclude, grep --exclude-dir (not --exclude-from, which reads
    # its file).
    re.compile(rf"(?<!\S)--exclude(?:-dir)?(?:=|\s+){EXCLUSION_VALUE}"),
    # rg -g/--glob/--iglob with a negated glob; a glob without ! includes files.
    re.compile(
        r"""(?<!\S)(?:-g\s*|--i?glob(?:=|\s+))(?:'![^']*'|"![^"]*"|\\?![^\s'"|;&<>()`]+)"""
    ),
)
# fd's -E is --exclude; grep's -E is extended regexp, so only after fd.
FD_EXCLUDE = re.compile(rf"(?<!\S)-E\s*{EXCLUSION_VALUE}")


# Commands whose --exclude/--exclude-dir or negated -g/--glob value names what is not read.
EXCLUSION_OWNERS = {"grep", "egrep", "fgrep", "rg", "tar", "rsync", "fd", "fdfind"}


def stage_command(stage: str) -> str | None:
    words = stage.split()
    while words and (words[0] == "command" or re.match(r"^[A-Za-z_]\w*=", words[0])):
        words.pop(0)
    return os.path.basename(words[0]) if words else None


def strip_exclusion_values(clause: str) -> str:
    """The clause without the values of exclusion options, which name what is not read.

    Each pipeline stage drops only its own command's exclusion values: fd's -E is
    --exclude, but grep/sed/cat -E downstream is not, so a grep -E stage after fd keeps
    its secret-file operand. A clause whose pipes cannot be split keeps everything."""
    stages = split_top_level_pipes(clause)
    if stages is None:
        return clause
    kept = []
    for stage in stages:
        command = stage_command(stage)
        if command in EXCLUSION_OWNERS:
            for option in EXCLUSION_OPTIONS:
                stage = option.sub(" ", stage)
        if command in ("fd", "fdfind"):
            stage = FD_EXCLUDE.sub(" ", stage)
        kept.append(stage)
    return " | ".join(kept)


def check_bash_command(command: str) -> str | None:
    cleaned = strip_safe_text_heredoc(command)
    dotenv_hits = extract_dotenv_tokens(cleaned)
    if not dotenv_hits:
        return None
    clauses = split_top_level_clauses(cleaned)
    if not clauses:
        return dotenv_hits[0]
    for clause in clauses:
        if extract_dotenv_tokens(clause):
            clause = strip_exclusion_values(clause)
        clause_hits = extract_dotenv_tokens(clause)
        if not clause_hits:
            continue
        if (
            is_safe_metadata_clause(clause)
            or is_safe_echo_clause(clause)
            or is_safe_key_list_pipeline(clause)
            or is_safe_allowlist_grep(clause)
            or is_safe_jq_json_clause(clause)
            or is_safe_grep_non_dotenv_targets(clause)
        ):
            continue
        return clause_hits[0]
    return None


def main() -> int:
    sentinel = recovery_sentinel()
    try:
        if os.environ.get("DOTENV_READ_GATE_OFF") == "1" or sentinel_exists(sentinel):
            return 0
        raw = sys.stdin.read()
        if not raw or not raw.strip():
            hook_deny(
                "❌ [dotenv-read-gate] 收到空 payload，安全型 gate 預設拒絕（fail closed）。"
            )
            return 0
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            hook_deny(
                "❌ [dotenv-read-gate] payload 格式非 JSON object，安全型 gate 預設拒絕（fail closed）。"
            )
            return 0
        session_id = str(payload.get("session_id") or "")
        tool_name = payload.get("tool_name", "")
        tool_input = payload.get("tool_input")
        if not isinstance(tool_input, dict):
            hook_deny(
                "❌ [dotenv-read-gate] tool_input 缺失或格式錯誤，安全型 gate 預設拒絕（fail closed）。",
                session_id,
                str(tool_name),
                "invalid_tool_input",
            )
            return 0

        if tool_name == "Read":
            file_path = str(tool_input.get("file_path") or "")
            if is_protected_dotenv_path(file_path):
                hook_deny(
                    f"❌ [dotenv-read-gate] 禁止直接用 Read 讀取環境變數秘密檔（{file_path}），避免整檔秘密印進 context。"
                    f'替代路徑：(1) 只列欄位名：command grep -E "^[A-Za-z_][A-Za-z0-9_]*=" "{file_path}" | cut -d= -f1；'
                    f'(2) 只讀非敏感白名單 key：command grep -E "^(PORT|NODE_ENV|API_URL|HOST)=" "{file_path}"。'
                    f"若為文件／測試內容誤攔，請改走 Write／Edit 落檔再執行，或由使用者建立 ~/.local/state/agent-hooks/dotenv-read-gate.off 暫停。",
                    session_id,
                    "Read",
                    file_path,
                )
            return 0

        if tool_name == "Bash":
            command = str(tool_input.get("command") or "")
            blocked_target = check_bash_command(command)
            if blocked_target:
                hook_deny(
                    f"❌ [dotenv-read-gate] 禁止在 Bash 直接傾印或以黑名單遮罩讀取環境變數秘密檔（{blocked_target}）。"
                    f'替代路徑：(1) 只列欄位名（後可接 | tr/grep/sort/wc）：command grep -E "^[A-Za-z_][A-Za-z0-9_]*=" "{blocked_target}" | cut -d= -f1；'
                    f'(2) 只讀非敏感白名單 key（禁含 PASS/SECRET/KEY/TOKEN）：command grep -E "^(PORT|NODE_ENV|API_URL|HOST)=" "{blocked_target}"。'
                    f"若為 heredoc／文件／測試 payload 談論該指令被誤攔，請改走 Write／Edit 落檔再執行，或由使用者建立 ~/.local/state/agent-hooks/dotenv-read-gate.off 暫停。",
                    session_id,
                    "Bash",
                    blocked_target,
                )
                return 0
            varlock = check_varlock_command(command)
            if varlock:
                hook_ask(
                    f"⚠️ [dotenv-read-gate] {varlock}。查看環境變數請用 varlock load --agent"
                    "（sensitive 值會遮蔽）；確定要讓明文進入對話再允許。"
                )
            return 0

        return 0
    except Exception as exc:  # noqa: BLE001 - fail closed on any error
        hook_deny(
            f"❌ [dotenv-read-gate] 內部判定例外（{type(exc).__name__}），安全型 gate 預設拒絕（fail closed）。"
        )
        return 0


if __name__ == "__main__":
    sys.exit(main())
