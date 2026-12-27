"""imp Contract 提醒、待驗清單與 Stop 收據關卡（PreToolUse / PostToolUse / Stop）。

用法：imp-contract preflight|pending|stop，stdin 是 hook payload。只在路徑往上找得到
.imp.toml 的 repo 生效；Contract 怎麼解析、哪些檔受管、收據是否有效，全由 charliie-dev/meta
的 imp:covers、imp:check、imp:verify 判定（經 repo 的 mise task include 呼叫），本檔不重做。

- preflight（PreToolUse Write/Edit/MultiEdit/NotebookEdit）：改到某份 Contract `covers` 的檔，
  每個 session 每份 Contract 注入一次提醒（id、標題、tests、要跑的指令；份數多時只列 id）。不擋。
  covers 可以只寫檔案裡的函式（`src/a.rs::load`）：本檔算出這次改到舊檔的哪幾行，交給
  imp:covers --lines 判斷碰到誰；算不出行號，或 --lines 失敗，就照整個檔列。meta 舊到不認得
  這種寫法時，寫函式的 Contract 查不出來，提醒裡會請 agent 更新 meta。
- pending（PostToolUse 同上）：把該 Contract 記入本 session 待驗清單。covers 寫函式時，再用新檔的
  行號問一次，併進隔壁函式的程式才不會漏；磁碟上的檔跟預期不同（例如 formatter 改過）就問整個檔。
  這時才找到的 Contract 也提醒一次。
  改的是 docs/contract/*.md 或 .imp.toml 時當場跑 imp:check，失敗就以 decision=block 把錯誤回給 agent。
  Contract 通過 imp:check 且 frontmatter 跟本 session 上次不同時，再跑 imp:blast（sem 找 covers
  以外的呼叫端），有結果就以 additionalContext 提示；只提示，出錯只記稽核。
  同一時點，每個 session 每份 Contract 提示一次用 contract-review skill 審內容。
- stop（Stop）：待驗清單裡有 tests 的 Contract 都要有 imp:verify 認可的收據（最後一次
  imp:run 全過，且 tests、執行指令、被涵蓋檔與測試檔內容都沒變），否則 block 並列出指令。

0. Threat model：
- 防漂移：誠實但健忘的 agent 改了受 Contract 管的程式卻沒跑它的測試就收工。
- 明文不承諾：
  1. 只看 Write/Edit/MultiEdit/NotebookEdit；用 Bash（sed -i、python、git checkout）改檔不會進待驗清單。
  2. 收據放在 repo 外的使用者快取（~/.cache/imp/receipts），agent 能直接寫一筆假的；收據是
     「跑過」的紀錄，不是證明。要人在場的關卡是之後的 permit。
  3. 型別是「提示型偏安全」：Stop 有自動放行（缺收據集合連續 3 次不變，或本 session 累計 block 6 次），
     且 mise 或 imp 本身出錯一律放行，只留 systemMessage 與稽核紀錄。連停數次就能繞過。
  4. Contract 的 `tests: []` 只提醒不要求收據；Contract 內容寫得對不對不在這裡判。
  5. imp:blast 是靜態分析的參考：sem 解不開的動態呼叫、dot 目錄裡的檔都不在清單內，
     沒列出的呼叫端不代表不存在。
  6. covers 寫函式的 Contract，只在改到那些函式（或它列出的測試）時提醒；改到沒有任何 Contract
     寫到的函式就不提醒。漏寫的函式要靠 Contract 審查與 repo 自己的全套測試補上。

1. Surface 四分表：
| 類別 | 範圍 |
|---|---|
| Locked | 本檔（kura plugins/imp，裝在 agent 的 plugin cache）、meta 的 imp-check.py / imp-receipt.py（repo 不留副本） |
| Editable | repo 內的程式、docs/contract/*.md、.imp.toml（改後當場 imp:check） |
| Append-only | ~/.local/state/agent-hooks/imp-contract.jsonl（Stop 放行、錯誤與 imp:blast 失敗的稽核） |
| Human-controlled | plugin 啟用設定、~/.local/state/agent-hooks/imp-contract.disabled、env IMP_CONTRACT_DISABLE=1；只關 imp:blast：imp-blast.disabled、env IMP_BLAST_DISABLE=1；只關 contract-review 提示：imp-review-nudge.disabled、env IMP_REVIEW_NUDGE_DISABLE=1 |

Locked 面三路徑：
- bootstrap：使用者從 kura marketplace 安裝並啟用 imp plugin，hooks.json 隨 plugin 生效；meta 的 atom
  經 mise include 取得，repo 沒有 include 時 mise 找不到 task，本檔一律放行。
- update：本檔改在 kura 走 commit，再由使用者更新 plugin；meta 改動走 meta 的 PR，repo 以 ?ref=main 取用。
- recovery：建立 sentinel（agent-guard 對該目錄寫入一律 ask）或設 env，三個模式都立即放行；
  或停用 plugin。

4. 繞行場景表：
1. 用 Bash 改受管檔 → 不承諾（第 1 條）；下次用 Edit 改到同一 Contract 的檔仍會進清單。
2. 改了測試或 run 範本讓測試變空 → imp:verify 比對 tests 與指令，收據作廢；Contract 改 tests 本身
   會被 pending 當成「改到 Contract 檔」記入清單，也要重跑。
3. 跑完測試再改程式 → 收據記的是跑之前的內容 sha256，imp:verify 判定 stale。
4. 直接寫假收據 → 不承諾（第 2 條）。
5. 連續 Stop 不跑測試 → 第 3 次相同缺漏或第 6 次 block 放行，寫稽核紀錄（第 3 條）。
6. 把 mise 弄壞或讓 imp:verify 逾時 → 放行並寫稽核紀錄（第 3 條；提示型）。
7. 在 docs/ 多放一個 .imp.toml，讓 root 搜尋停在 docs/ → imp_roots 收集每個有 .imp.toml 的祖先，
   不停在最近一個；repo 根的提醒與 imp:check 照跑（docs/ 那個沒有 Contract，不會多呼叫 mise）。
8. 在 docs/contract/ 放一個空的或亂寫的 .git → 只有 git 會認的 repo 頂層（.git/HEAD，或 gitdir:
   指向有 HEAD 的目錄）才停。寫一個指向真 gitdir 的 .git 檔仍能讓搜尋停下：提示型只防誠實的
   agent，用 Write／Edit 建這種檔時 imp-permit-gate 會 ask。
9. 用別的拼法改 Contract → _edited_path 先照工具的解析方式正規化（展開開頭的 `~`／`~/`、相對路徑
   接 payload cwd、純字面 normpath），`c1.md/.`、`nope/../c1.md`、`~/../<repo>/...` 都落到同一個路徑；
   大小寫不同（docs/Contract/c1.md、.IMP.TOML）由 contract_rel 以 dev/inode 比對，照樣跑 imp:check
   並用磁碟真名給 imp:blast。受管程式檔換大小寫時 imp:covers 的 glob 可能對不上，不承諾。
"""

from __future__ import annotations

import contextlib
import difflib
import fcntl
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

EDIT_TOOLS = frozenset({"Write", "Edit", "MultiEdit", "NotebookEdit"})
SAME_LIMIT = 3  # IMP_CONTRACT_SAME_LIMIT：同一組缺漏連續出現幾次就放行
TOTAL_LIMIT = 6  # IMP_CONTRACT_TOTAL_LIMIT：一個 session 累計 block 幾次就放行
TIMEOUT = 20  # IMP_CONTRACT_TIMEOUT：covers / check 的秒數；verify 給三倍
BUDGET = 20  # IMP_CONTRACT_BUDGET：編輯前、後各自查 covers 的總秒數，所有 repo 共用；編輯前的 hook 上限是 30 秒
STOP_BUDGET = 80  # IMP_CONTRACT_STOP_BUDGET：Stop 跑 imp:verify 的總秒數，所有 repo 共用；hook 上限是 90 秒
DIFF_LIMIT = 250_000  # 差異兩邊的行數相乘超過這個數就不逐行比，整段都算改到
BLAST_BUDGET = 15  # IMP_BLAST_BUDGET：imp:blast 掃描的秒數上限（mise 呼叫再多給 15 秒）
_SESSION_RE = re.compile(r"[^A-Za-z0-9_-]")
_COVERS_RE = re.compile(r"^covers:", re.MULTILINE)
# covers 裡寫了名稱的項目（src/a.rs::load）；內文誤中只會多帶一個 --lines，結果不變。
_NAMED_COVERS_RE = re.compile(r"^(?:covers:|\s+- ).*[^\s:]::[^\s:]", re.MULTILINE)
# attribute 或 decorator，以及它跟宣告之間可以夾的註解。
_ATTRIBUTE_RE = re.compile(r"\s*(#!?\[|@)")
_LEADING_RE = re.compile(r"\s*($|#|@|//|/\*|\*)")
_CONTRACT_RE = re.compile(r"docs/contract/[^/]+\.md")
_CONTROL_RE = re.compile(
    "[\x00-\x08\x0b-\x1f\x7f\u200e\u200f\u202a-\u202e\u2066-\u2069]"
)


def _int_env(name: str, default: int) -> int:
    try:
        v = int(os.environ.get(name, ""))
    except ValueError:
        return default
    return v if v > 0 else default


def state_dir() -> Path:
    return Path(
        os.environ.get("IMP_CONTRACT_STATE_DIR")
        or os.path.expanduser("~/.local/state/agent-hooks")
    )


def disabled() -> bool:
    return (
        os.environ.get("IMP_CONTRACT_DISABLE") == "1"
        or (state_dir() / "imp-contract.disabled").exists()
    )


def clean(text: str, limit: int = 2000) -> str:
    """去掉控制字元與雙向文字，並截斷：Contract 標題、imp 錯誤訊息都會被塞進給 agent 的訊息。"""
    text = _CONTROL_RE.sub("", text)
    return text if len(text) <= limit else text[:limit] + "…"


def fit(entries: list[tuple[str, str]], limit: int) -> tuple[str, list[str]]:
    """entries 是 (id, 整行)。回傳不超過 limit 字的清單，以及清單裡真的有列出的 id。

    整行最多用掉一半，放不下的改列 id；連 id 都放不下的只報數量，由呼叫端決定下次再列。"""
    lines, short, shown = [], [], []
    left = limit // 2
    for cid, line in entries:
        if len(line) < left:
            left -= len(line) + 1
            lines.append(line)
            shown.append(cid)
        else:
            short.append(cid)
    left += limit - limit // 2 - 80  # 80：下面兩行的固定文字
    listed = []
    for cid in short:
        if len(cid) + 3 < left:
            left -= len(cid) + 3
            listed.append(cid)
    if listed:
        ids = " ".join(f"`{cid}`" for cid in listed)
        lines.append(f"- 另外 {len(listed)} 份只列 id：{ids}")
    if len(listed) < len(short):
        lines.append(f"- 還有 {len(short) - len(listed)} 份放不下，下次再列")
    return "\n".join(lines), shown + listed


def sections(
    groups: list[tuple[str, list[tuple[str, str]]]], label: str, limit: int = 9000
) -> tuple[str, dict[str, list[str]]]:
    """每個 repo 一段（label 後接 repo 路徑），總長不超過 limit；放不下的 repo 整段留到下次。"""
    parts, shown, skipped = [], {}, 0
    left = limit - 60  # 60：下面那行的固定文字
    share = left // max(len(groups), 1)
    for root, entries in groups:
        head = f"{label}{root}\n"
        text, ids = fit(entries, share - len(head) - 1)
        if not ids or len(head) + len(text) + 1 > left:
            skipped += 1
            continue
        left -= len(head) + len(text) + 1
        parts.append(head + text)
        shown[root] = ids
    if skipped:
        parts.append(f"（還有 {skipped} 個 repo 的 Contract 放不下，下次再列）")
    return "\n".join(parts), shown


def _git_boundary(d: Path) -> bool:
    """d 是 git 自己會認的 repo 頂層：.git 目錄裡有 HEAD，或 .git 檔的 gitdir: 指向有 HEAD 的目錄
    （submodule、worktree）。空的或亂寫的 .git 不算，免得一個假 .git 讓外層 Contract 掉出範圍。"""
    g = d / ".git"
    if g.is_dir():
        return (g / "HEAD").is_file()
    try:
        text = _read_regular(g)
    except OSError:
        return False
    first = text.splitlines()[0] if text else ""
    target = first.removeprefix("gitdir:").strip()
    if not first.startswith("gitdir:") or not target:
        return False
    return (d / target / "HEAD").is_file()  # 絕對路徑時 d / target 就是 target


def imp_roots(path: str) -> list[Path]:
    """每個放著 .imp.toml 的祖先目錄，近的在前；碰到真的 git repo 頂層或 HOME 為止。

    不在最近的 .imp.toml 停：在 docs/ 多一個 .imp.toml 不會讓 repo 根的 Contract 掉出範圍。
    跟 imp-permit-gate 一樣看真實路徑與字面路徑兩種寫法，同一目錄（dev/inode）只留一個。
    gate 不在 .git 停（它以檔案身分比對目標，多找的 root 無害）；這裡在真的 repo 邊界停，
    因為 covers 是 glob，repo 內的 worktree 或 submodule 不該再套外層 repo 的 covers。"""
    home = Path(os.path.realpath(os.path.expanduser("~")))
    real = Path(os.path.realpath(path))
    lexical = Path(os.path.normpath(path))
    out: list[Path] = []
    seen: set[tuple[int, int]] = set()
    for p in [real] if lexical == real else [real, lexical]:
        for d in [p, *p.parents] if p.is_dir() else p.parents:
            try:
                st = os.stat(d)
            except OSError:
                continue
            if (d / ".imp.toml").is_file() and (st.st_dev, st.st_ino) not in seen:
                seen.add((st.st_dev, st.st_ino))
                out.append(d)
            if d == home or _git_boundary(d):
                break
    return out


def contract_rel(root: Path, path: str) -> str | None:
    """path 這個檔（以 dev/inode 比對，不看拼法）是 root 的 .imp.toml 或 docs/contract/*.md 時，
    回傳它在磁碟上的真名（.imp.toml 或 docs/contract/<name>）；否則 None。"""
    try:
        st = os.stat(path)
    except OSError:
        return None

    def same(p: Path) -> bool:
        try:
            s = os.stat(p)
        except OSError:
            return False
        return (s.st_dev, s.st_ino) == (st.st_dev, st.st_ino)

    if same(root / ".imp.toml"):
        return ".imp.toml"
    try:
        with os.scandir(root / "docs" / "contract") as it:
            names = sorted(e.name for e in it)
    except OSError:
        return None
    for name in names:
        rel = f"docs/contract/{name}"
        if _CONTRACT_RE.fullmatch(rel) and same(root / "docs" / "contract" / name):
            return rel
    return None


def has_covers(root: Path, pattern: re.Pattern = _COVERS_RE) -> bool:
    for f in (root / "docs" / "contract").glob("*.md"):
        with contextlib.suppress(OSError):
            if pattern.search(f.read_text(encoding="utf-8", errors="replace")):
                return True
    return False


def mise(
    root: Path, task: str, *args: str, timeout: float
) -> subprocess.CompletedProcess:
    exe = os.environ.get("IMP_CONTRACT_MISE") or shutil.which("mise")
    if not exe:
        raise RuntimeError("mise not found on PATH")
    return subprocess.run(
        [exe, "run", "-q", task, *args],
        cwd=root,
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
        timeout=timeout,
        check=False,
    )


# ---- session state -------------------------------------------------------------------------


def _state_path(session: str) -> Path:
    return (
        state_dir()
        / "imp-contract"
        / f"{_SESSION_RE.sub('_', session)[:128] or 'unknown'}.json"
    )


def _read_regular(path: Path) -> str | None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise OSError(f"not a regular file: {path}")
        return f.read().decode("utf-8", "replace")


@contextlib.contextmanager
def session_state(session: str):
    """鎖住並讀寫本 session 的狀態；平行的 Edit hook 不會互相蓋掉。"""
    path = _state_path(session)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    lock_fd = os.open(
        path.with_suffix(".lock"),
        os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
        0o600,
    )
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        raw = _read_regular(path)
        try:
            state = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            state = {}
        if not isinstance(state, dict):
            state = {}
        for key, empty in (
            ("reminded", []),
            ("pending", {}),
            ("edits", {}),  # 待驗 Contract 各被記過幾次；Stop 用它認出驗證期間的編輯
            ("covers", {}),
            ("stop", {}),
            ("blast", {}),
            ("review_nudged", []),
            ("notes", []),
        ):
            if not isinstance(state.get(key), type(empty)):
                state[key] = empty
        yield state
        # 寫暫存檔再 rename：rename 取代的是目錄項本身，路徑被換成 symlink 也不會寫到別處。
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".imp-contract.")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(state, f, ensure_ascii=False)
        os.replace(tmp, path)
    finally:
        os.close(lock_fd)


def audit(event: dict) -> None:
    path = state_dir() / "imp-contract.jsonl"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(
            path,
            os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
            0o600,
        )
    except OSError as e:
        print(f"imp-contract: cannot write audit log: {e}", file=sys.stderr)
        return
    try:
        st = os.fstat(fd)
        if stat.S_ISREG(st.st_mode) and st.st_nlink == 1:
            event = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), **event}
            os.write(fd, (json.dumps(event, ensure_ascii=False) + "\n").encode())
        else:
            print(
                f"imp-contract: audit log is not a regular file: {path}",
                file=sys.stderr,
            )
    finally:
        os.close(fd)


# ---- modes ---------------------------------------------------------------------------------


def _edited_path(payload: dict) -> str | None:
    if payload.get("tool_name") not in EDIT_TOOLS:
        return None
    ti = payload.get("tool_input") or {}
    p = ti.get("file_path") or ti.get("notebook_path")
    if not isinstance(p, str) or not p:
        return None
    # 跟 imp-permit-gate 的 tool_path 同一套：工具怎麼解析就怎麼解析（展開開頭的 ~／~/、
    # 相對路徑接 payload cwd、純字面 normpath，不先 stat），c1.md/. 與 nope/../c1.md 才認得出來。
    if p == "~" or p.startswith("~/"):
        p = os.path.expanduser("~") + p[1:]
    cwd = payload.get("cwd")
    return os.path.normpath(
        os.path.join(cwd if isinstance(cwd, str) and cwd else os.getcwd(), p)
    )


def _proposed(payload: dict, text: str) -> str | None:
    """改完之後的內容；工具會自己報錯的（old_string 不在檔內）與 NotebookEdit 回 None。"""
    tool, ti = payload.get("tool_name"), payload.get("tool_input") or {}
    if tool == "Write":
        content = ti.get("content")
        return content if isinstance(content, str) else None
    edits = ti.get("edits") if tool == "MultiEdit" else [ti] if tool == "Edit" else None
    if not isinstance(edits, list):
        return None
    for e in edits:
        e = e if isinstance(e, dict) else {}
        old, new = e.get("old_string"), e.get("new_string")
        if not isinstance(old, str) or not isinstance(new, str) or old not in text:
            return None
        text = text.replace(old, new, -1 if e.get("replace_all") else 1)
    return text


def changed_lines(old: str, new: str) -> str | None:
    """new 改到 old 的哪幾行（從 1 起算），寫成 imp:covers --lines 的格式；沒有差異回 None。

    行數有增減時，前後都算到最近的非空行，寧可多列：增減的行可能屬於隔壁的函式（例如它的
    attribute）。改到的頭或尾是空行時，那一側也一樣。
    先去掉相同的頭尾，大檔只改一處時 difflib 才不會慢。"""
    a, b = old.split("\n"), new.split("\n")
    head = 0
    while head < min(len(a), len(b)) and a[head] == b[head]:
        head += 1
    tail = 0
    while tail < min(len(a), len(b)) - head and a[-1 - tail] == b[-1 - tail]:
        tail += 1
    x, y = a[head : len(a) - tail], b[head : len(b) - tail]
    if not x and not y:
        return None
    if len(x) * len(y) > DIFF_LIMIT:
        blocks = [(0, len(x), 0, len(y))]
    else:
        ops = difflib.SequenceMatcher(None, x, y, autojunk=False).get_opcodes()
        blocks = [op[1:] for op in ops if op[0] != "equal"]
    out = []
    for i1, i2, j1, j2 in blocks:
        first, last = head + i1 + 1, head + i2
        resized = j2 - j1 != i2 - i1
        # 隔著空行加在函式或 class 尾端的程式也屬於它（Python 沒有結尾的括號可以碰到）。
        if resized or not x[i1].strip():
            first -= 1
            while first > 1 and not a[first - 1].strip():
                first -= 1
        if resized or not x[i2 - 1].strip():
            last += 1
            while last < len(a) and not a[last - 1].strip():
                last += 1
        # attribute 屬於下面的宣告；中間隔著註解和空行時，sem 認不出來。
        if 0 < last <= len(a) and _ATTRIBUTE_RE.match(a[last - 1]):
            while last < len(a) and _LEADING_RE.match(a[last - 1]):
                last += 1
        out.append(f"{max(first, 1)}-{min(max(last, 1), len(a))}")
    return ",".join(out)


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def _edit_lines(payload: dict, path: str) -> tuple[str | None, dict | None]:
    """這次改到舊檔的哪幾行，以及新檔的行號與內容指紋（給 pending 用）。"""
    try:
        old = _read_regular(Path(os.path.realpath(path)))
    except OSError:
        return None, None
    new = _proposed(payload, old) if old is not None else None
    if new is None or new == old:
        return None, None
    after = {"lines": changed_lines(new, old), "digest": _digest(new)}
    return changed_lines(old, new), after


def _covering_after(
    root: Path, path: str, after: dict | None, deadline: float
) -> list[dict]:
    """改完後新檔的那些行屬於哪些 Contract；不知道行號，或檔案跟預期不同，就問整個檔。"""
    lines = None
    if after:
        now = _read_regular(Path(os.path.realpath(path)))
        if now is not None and _digest(now) == after["digest"]:
            lines = after["lines"]
    return _covering(root, path, lines, deadline=deadline) or []


def _await_receipts(st: dict, root: Path, contracts: list[dict]) -> None:
    ids = [c["id"] for c in contracts if c.get("tests")]
    if ids:
        have = st["pending"].setdefault(str(root), [])
        have += [i for i in ids if i not in have]
        for i in ids:
            key = f"{root}\t{i}"
            st["edits"][key] = st["edits"].get(key, 0) + 1


def _covers_key(payload: dict, root: Path, path: str) -> str:
    # 帶 tool_use_id：每次編輯碰到的函式不同，同檔的另一次編輯不能蓋掉這次的答案。
    return f"{root}\t{os.path.realpath(path)}\t{payload.get('tool_use_id') or ''}"


def _contracts(r: subprocess.CompletedProcess) -> list[dict]:
    data = json.loads(r.stdout)
    if not isinstance(data, list):
        raise ValueError(f"imp:covers printed {type(data).__name__}, not a list")
    return [c for c in data if isinstance(c, dict) and isinstance(c.get("id"), str)]


def _covering(
    root: Path,
    path: str,
    lines: str | None = None,
    notes: list[str] | None = None,
    deadline: float | None = None,
) -> list[dict] | None:
    # None：repo 沒有任何 covers（不必呼叫 mise）或 mise 失敗，都不留快取。
    def within(seconds: float) -> float:
        if deadline is None:
            return seconds
        return min(seconds, max(deadline - time.monotonic(), 0.01))

    if not has_covers(root):
        return None
    timeout = _int_env("IMP_CONTRACT_TIMEOUT", TIMEOUT)
    data = failed = None
    if lines and has_covers(root, _NAMED_COVERS_RE):
        # 失敗多半是 repo 的 meta 還沒有 --lines，或 sem 裝不起來：退回整個檔。只給一半秒數，
        # 留時間給那次重問。
        try:
            r = mise(
                root, "imp:covers", "--lines", lines, path, timeout=within(timeout) / 2
            )
            failed = r if r.returncode != 0 else None
            data = _contracts(r) if r.returncode == 0 else None
        except (ValueError, subprocess.TimeoutExpired):
            pass
    if data is None:
        r = mise(root, "imp:covers", path, timeout=within(timeout))
        if r.returncode != 0:
            return None
        data = _contracts(r)
        if failed and notes is not None:
            notes.append(
                f"{root} 的 `mise run imp:covers --lines` 失敗（exit {failed.returncode}）。meta 若是舊版，"
                "covers 只寫函式的 Contract 不會列在這裡；跑 `mise run meta:bump` 更新後再改。"
            )
    return data


def _reminder(
    st: dict, found: list[tuple[Path, list[dict]]], limit: int = 9000
) -> str | None:
    """found 裡這個 session 還沒提醒過的 Contract；真的列出的記進 st。"""
    groups = []
    for root, contracts in found:
        entries = []
        for c in contracts:
            if f"{root}\t{c['id']}" in st["reminded"]:
                continue
            tests = ", ".join(map(str, c.get("tests") or []))
            tail = (
                f"tests：{tests} → 收工前在 repo 根目錄跑 `mise run imp:run {c['id']}`"
                if tests
                else "沒有 tests，只靠 review 守住"
            )
            line = f"- `{c['id']}`（{c.get('path', '')}）：{c.get('title', '')}；{tail}"
            entries.append((c["id"], line))
        if entries:
            groups.append((str(root), entries))
    if not groups:
        return None
    text, shown = sections(groups, "repo：", limit)
    st["reminded"] += [f"{root}\t{cid}" for root, ids in shown.items() for cid in ids]
    return (
        "imp-contract：這次的改動受下列 Contract 管。改動不能違反 Contract；若要改 Contract 本身，"
        "先跟使用者確認。\n" + text
    )


def preflight(payload: dict, session: str) -> dict | None:
    path = _edited_path(payload)
    # 先問完每個 repo 再記錄：後面的 repo 出錯時，前面的不會只留下「已提醒」卻沒有訊息。
    # 沒有 covers 的 repo 不必問，也不分走時間。
    roots = [r for r in imp_roots(path) if has_covers(r)] if path else []
    lines, after = _edit_lines(payload, path) if roots else (None, None)
    notes: list[str] = []
    deadline = time.monotonic() + _int_env("IMP_CONTRACT_BUDGET", BUDGET)
    found = []
    for n, root in enumerate(roots):
        now = time.monotonic()
        try:
            contracts = _covering(
                root, path, lines, notes, now + (deadline - now) / (len(roots) - n)
            )
        except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as e:
            # 不留快取：PostToolUse 會照整個檔再問一次。
            print(f"imp-contract preflight: {root}: {e}", file=sys.stderr)
            continue
        if contracts is not None:
            found.append((root, contracts))
    with session_state(session) as st:
        for root, contracts in found:
            # 空結果也快取，PostToolUse 就不必再問一次 mise。
            key = _covers_key(payload, root, path)
            earlier = st["covers"].get(key)
            earlier = earlier if isinstance(earlier, dict) else {}
            ids = {c["id"] for c in contracts}
            st["covers"][key] = {
                "root": str(root),
                # 沒有 tool_use_id 的 client 共用一格，所以合併而不是取代。
                "contracts": contracts
                + [c for c in earlier.get("contracts", []) if c["id"] not in ids],
                "after": after,
            }
        fresh = [n for n in notes if n not in st["notes"]]
        reminder = _reminder(st, found, 9000 - sum(len(n) + 1 for n in fresh))
        st["notes"] += fresh
    if reminder:
        fresh.append(reminder)
    if not fresh:
        return None
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "additionalContext": clean("\n".join(fresh), 9500),
        }
    }


def _blast_disabled() -> bool:
    return (
        os.environ.get("IMP_BLAST_DISABLE") == "1"
        or (state_dir() / "imp-blast.disabled").exists()
    )


def _frontmatter_digest(path: str) -> str | None:
    try:
        text = _read_regular(Path(path))
    except OSError:
        return None
    if not text or not text.startswith("---"):
        return None
    end = text.find("\n---", 3)
    head = text[: end if end != -1 else len(text)]
    return hashlib.sha256(head.encode("utf-8")).hexdigest()


def _fmt_dep(d: dict) -> str:
    line = d.get("line")
    where = f"{d.get('file')}:{line}" if line else str(d.get("file"))
    return f"{d.get('name')}（{where}）"


def blast_note(root: Path, rel: str, path: str, session: str) -> str | None:
    """Contract 寫入且 imp:check 通過後：以 imp:blast 列出 covers 以外的呼叫端。

    rel 是 contract_rel 給的磁碟真名。每份 Contract 的 frontmatter 沒變就不重跑；
    出錯只記稽核，不提示。"""
    if (
        _blast_disabled()
        or _CONTRACT_RE.fullmatch(rel) is None
        or rel.endswith("/behaviors.md")
    ):
        return None
    digest = _frontmatter_digest(path)
    if digest is None:
        return None
    key = f"{root}\t{rel}"
    with session_state(session) as st:
        if st["blast"].get(key) == digest:
            return None
        st["blast"][key] = digest
    budget = _int_env("IMP_BLAST_BUDGET", BLAST_BUDGET)
    os.environ["IMP_BLAST_BUDGET"] = str(budget)
    try:
        r = mise(root, "imp:blast", rel, timeout=budget + 15)
        data = json.loads(r.stdout) if r.returncode == 0 else None
    except (subprocess.TimeoutExpired, ValueError, RuntimeError, OSError) as e:
        audit(
            {
                "event": "blast_error",
                "repo": str(root),
                "path": rel,
                "error": repr(e)[:300],
            }
        )
        return None
    if not isinstance(data, dict):
        audit(
            {
                "event": "blast_error",
                "repo": str(root),
                "path": rel,
                "error": f"exit {r.returncode}: {clean((r.stderr or '').strip(), 300)}",
            }
        )
        return None
    outside = [o for o in data.get("outside") or [] if isinstance(o, dict)]
    unseen = [str(u) for u in data.get("unseen") or []]
    if not outside and not unseen:
        return None
    lines = [
        (
            f"imp-contract：`{data.get('contract')}` 的 covers 涵蓋 {data.get('covered')} 個檔。"
            "sem 找到下列 entity 在 covers 以外有呼叫端；動工前確認這些呼叫端會不會受影響，"
            "或該不該納進 covers："
        )
    ]
    for o in outside:
        deps = [d for d in o.get("dependents") or [] if isinstance(d, dict)]
        shown = "、".join(_fmt_dep(d) for d in deps[:5])
        more = f" 等 {len(deps)} 處" if len(deps) > 5 else ""
        lines.append(f"- `{o.get('entity')}`（{o.get('file')}）← {shown}{more}")
    if not outside:
        lines.append("- 能分析的檔都沒有 covers 以外的呼叫端。")
    if unseen:
        lines.append(
            "sem 不分析 dot 目錄，這些檔的呼叫端沒查：" + "、".join(unseen[:10])
        )
    if data.get("incomplete"):
        lines.append(
            f"有 {data['incomplete']} 個 entity 的呼叫端 sem 沒能全部找到（別名、動態呼叫、不認得的名稱），"
            "清單可能不完整。"
        )
    if data.get("truncated"):
        lines.append("掃描到上限就停了，只列出前面的檔與 entity。")
    return "\n".join(lines)


def review_nudge(root: Path, rel: str, session: str) -> str | None:
    """Contract 通過 imp:check 後，每個 session 每份 Contract 提示一次 contract-review。"""
    if (
        os.environ.get("IMP_REVIEW_NUDGE_DISABLE") == "1"
        or (state_dir() / "imp-review-nudge.disabled").exists()
        or _CONTRACT_RE.fullmatch(rel) is None
        or rel.endswith("/behaviors.md")
    ):
        return None
    key = f"{root}\t{rel}"
    with session_state(session) as st:
        if key in st["review_nudged"]:
            return None
        st["review_nudged"].append(key)
    return (
        f"imp-contract：{rel} 通過了 imp:check（只驗格式）。在請人 approve 或開工前，"
        "用 contract-review skill 審它的內容：義務可不可測、tests 守不守得住、covers 大小、"
        "有沒有需求沒要的東西。使用者說不用就跳過。"
    )


def pending(payload: dict, session: str) -> dict | None:
    path = _edited_path(payload)
    notes, failures, found = [], [], []
    roots = imp_roots(path) if path else []
    if not roots:
        return None
    rels = {root: contract_rel(root, path) for root in roots}
    # 編輯前找到的先全部存好：後面查詢逾時、甚至整支 hook 被砍，也不會漏掉。
    cached = {}
    with session_state(session) as st:
        for root in roots:
            entry = st["covers"].pop(_covers_key(payload, root, path), None)
            if isinstance(entry, dict) and entry.get("root") == str(root):
                cached[root] = entry
                _await_receipts(st, root, entry["contracts"])
    deadline = time.monotonic() + _int_env("IMP_CONTRACT_BUDGET", BUDGET)
    # 只算真的要問的 repo，不必問的不分走時間。Contract 檔要再問：這次編輯可能才加上 tests 或
    # covers，編輯前的答案不算數。
    ask = [
        root
        for root in roots
        if has_covers(root)
        and (
            root not in cached
            or rels[root]
            or (cached[root].get("after") and has_covers(root, _NAMED_COVERS_RE))
        )
    ]
    for n, root in enumerate(ask):
        after = cached[root].get("after") if root in cached else None
        try:
            now = time.monotonic()
            later = _covering_after(
                root, path, after, now + (deadline - now) / (len(ask) - n)
            )
        except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as e:
            print(f"imp-contract pending: {root}: {e}", file=sys.stderr)
            continue
        found.append((root, later))
        with session_state(session) as st:
            _await_receipts(st, root, later)
    for root, rel in rels.items():
        if rel is None:
            continue
        try:
            r = mise(
                root, "imp:check", timeout=_int_env("IMP_CONTRACT_TIMEOUT", TIMEOUT)
            )
        except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as e:
            print(f"imp-contract pending: {root}: {e}", file=sys.stderr)
            continue
        if r.returncode == 0:
            notes += [
                n
                for n in (
                    review_nudge(root, rel, session),
                    blast_note(root, rel, path, session),
                )
                if n
            ]
        else:
            failures.append(
                f"imp-contract：imp:check 失敗（exit {r.returncode}），修好 Contract 或 .imp.toml 再繼續：\n"
                + clean((r.stderr or r.stdout).strip())
                + f"\nrepo：{root}"
            )
    # 每個 repo 合成一則放最前面：總長有上限，記成已提醒的才不會被截掉。
    with session_state(session) as st:
        reminder = _reminder(st, found, 9000 - sum(len(f) + 2 for f in failures))
    if not failures:
        if reminder:
            notes.insert(0, reminder)
        if not notes:
            return None
        return {
            "hookSpecificOutput": {
                "hookEventName": "PostToolUse",
                "additionalContext": clean("\n\n".join(notes), 9500),
            }
        }
    reason = "\n\n".join(failures + ([clean(reminder, 9500)] if reminder else []))
    return {"decision": "block", "reason": reason}


def _drop(st: dict, todo: dict[str, list[str]], edits: dict[str, int]) -> None:
    """只移除 todo 裡、開始驗證後沒再被編輯碰到的：subagent 可能同時在改檔。"""
    for root, ids in todo.items():
        st["pending"][root] = [
            i
            for i in st["pending"].get(root, [])
            if i not in ids
            or st["edits"].get(f"{root}\t{i}") != edits.get(f"{root}\t{i}")
        ]


def stop(payload: dict, session: str) -> dict | None:
    deadline = time.monotonic() + _int_env("IMP_CONTRACT_STOP_BUDGET", STOP_BUDGET)
    for _ in range(3):
        out, again = _verify_pending(session, deadline)
        if not again:
            return out
    return None  # 一直有新的編輯：留在待驗清單，下次 Stop 再驗。


def _verify_pending(session: str, deadline: float) -> tuple[dict | None, bool]:
    """驗一次待驗清單。第二個值：全過，但驗證期間又有新的編輯，要再驗一次。"""
    with session_state(session) as st:
        todo = {root: list(ids) for root, ids in st["pending"].items() if ids}
        edits = dict(st["edits"])
    if not todo:
        return None, False
    missing, errors, bad = [], [], {}
    for n, (root, ids) in enumerate(sorted(todo.items())):
        try:
            r = mise(
                Path(root),
                "imp:verify",
                *ids,
                timeout=min(
                    3 * _int_env("IMP_CONTRACT_TIMEOUT", TIMEOUT),
                    max(deadline - time.monotonic(), 0.01) / (len(todo) - n),
                ),
            )
            data = json.loads(r.stdout) if r.returncode in (0, 1) else None
            if not isinstance(data, dict) or not isinstance(data.get("missing"), list):
                raise TypeError(
                    f"imp:verify exit {r.returncode}: {clean(r.stderr.strip(), 300)}"
                )
            missing += [
                {**m, "root": root}
                for m in data["missing"]
                if isinstance(m, dict) and "id" in m
            ]
        except (
            OSError,
            RuntimeError,
            TypeError,
            ValueError,
            subprocess.TimeoutExpired,
        ) as e:
            errors.append(f"{root}: {e}")
            bad[root] = ids
    released = (
        {
            "systemMessage": clean(
                "imp-contract：無法確認測試收據，已放行：" + "；".join(errors), 600
            )
        }
        if errors
        else {}
    )
    same_limit = _int_env("IMP_CONTRACT_SAME_LIMIT", SAME_LIMIT)
    total_limit = _int_env("IMP_CONTRACT_TOTAL_LIMIT", TOTAL_LIMIT)
    with session_state(session) as st:
        if errors:
            # 提示型偏安全：判不出來的 repo 放行，留下紀錄；其他 repo 照擋。
            audit({"event": "error-release", "session": session, "errors": errors})
            _drop(st, bad, edits)
        if errors and not missing:
            _drop(st, todo, edits)
            st["stop"] = {}
            return released, False
        if not missing:
            _drop(st, todo, edits)
            st["stop"] = {}
            return None, any(st["pending"].values())
        fp = hashlib.sha256(
            "\n".join(sorted(f"{m['root']}\t{m['id']}" for m in missing)).encode()
        ).hexdigest()
        prev = st["stop"]
        same = prev.get("same", 0) + 1 if prev.get("fp") == fp else 1
        total = prev.get("total", 0) + 1
        ids = [f"{m['root']}:{m['id']}" for m in missing]
        if same >= same_limit or total >= total_limit:
            audit(
                {
                    "event": "loop-release",
                    "session": session,
                    "same": same,
                    "total": total,
                    "missing": ids,
                }
            )
            _drop(st, todo, edits)
            st["stop"] = {}
            return {
                "systemMessage": clean(
                    "imp-contract：連續 Stop 仍缺測試收據，已放行並記錄："
                    + ", ".join(ids),
                    600,
                )
            }, False
        st["stop"] = {"fp": fp, "same": same, "total": total}
    by_root: dict[str, list[tuple[str, str]]] = {}
    for m in missing:
        line = f"- `{m['id']}`（{m.get('reason', '')}）→ `{m.get('command', '')}`"
        by_root.setdefault(m["root"], []).append((m["id"], line))
    text, _ = sections(list(by_root.items()), "repo（在這裡執行）：")
    reason = (
        "imp-contract：這個 session 改過受 Contract 管的檔案，下列 Contract 還沒有有效的測試收據：\n"
        + text
        + "\n跑到全過再結束；失敗就修好再跑。確定無法執行（例如需要使用者登入或網路）時，"
        "向使用者說明原因後結束。" + f"\n（第 {total} 次，同一組缺漏第 {same} 次）"
    )
    return {"decision": "block", "reason": clean(reason, 9500), **released}, False


MODES = {"preflight": preflight, "pending": pending, "stop": stop}


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[1] not in MODES:
        print("usage: imp-contract preflight|pending|stop", file=sys.stderr)
        return 0
    if disabled():
        return 0
    try:
        payload = json.load(sys.stdin)
        if not isinstance(payload, dict):
            return 0
        session = str(payload.get("session_id") or "unknown")
        out = MODES[argv[1]](payload, session)
    except Exception as e:  # noqa: BLE001 - 提示型 hook：任何內部錯誤都放行，只留紀錄
        print(f"imp-contract {argv[1]}: {type(e).__name__}: {e}", file=sys.stderr)
        if argv[1] == "stop":
            audit({"event": "crash-release", "error": f"{type(e).__name__}: {e}"})
        return 0
    if out:
        print(json.dumps(out, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
