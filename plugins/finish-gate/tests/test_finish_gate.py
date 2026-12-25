"""Fixtures for hooks/finish_gate.py, run by `mise run test`. Detection fixtures call scan(); every
decision fixture runs the hook through hooks/_kura_run.py with the flags its hooks.json entry uses."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock
from pathlib import Path

sys.dont_write_bytecode = True

HOOKS = Path(__file__).resolve().parents[1] / "hooks"
RUNNER = HOOKS / "_kura_run.py"
sys.path.insert(0, str(HOOKS))

import finish_gate  # noqa: E402

BAD = "我推測不會有衝突，因為兩邊改的檔案不同，但我還沒實際跑過合併檢查。"
BAD2 = "這個工具支援哪些平台，我還沒查證。"
BAD3 = "標籤是在哪一層產生的，這點還沒驗證。"
GOOD = "跑了 `git merge-tree`，沒有衝突。本機已切回 main，分支已刪除。"

# Sentences an agent wrote or could write, grouped by the pattern they are there for (some also
# match a second pattern; test_options pins every pattern and option on its own).
LABEL_FIRST = [
    "合併檢查我還沒實際跑過。",
    "這部分我沒測。",
    "我自己沒跑。",
    "我還沒測試這個修正。",
    "我沒有在你的機器上實測。",
    "我沒有到官網核對價格。",
    "這個上限我這次沒重新確認。",
    "我沒有實際打開申請頁確認流程。",
    "但我還沒試過 `config set` 能不能寫入這個 key：",
    "有兩件事我沒有確認：",
    "應該可以，但我沒有實際跑過。",
    "我沒有在 CI 上跑。",
    "PR #12 我還沒驗證。",
    "我還沒確認已經刪除的 worktree 有沒有殘留。",
    "我沒測已刪除使用者的情境。",
    "我還沒實際開 Codex 確認它載入了。",
    "我並沒有驗證這個假設。",
    "可能是這次升版造成的，不過我還沒在本機重現。",
    # 還沒 negates a verb, so what follows is its object and not a compound noun
    "我還沒測試資料庫遷移。",
    "我還沒測試檔案上傳。",
    "我還沒檢查表單的錯誤訊息。",
    # 查／看／讀過
    "原因我沒有查。",
    "這和搬遷有沒有關係，我還沒查。",
    "我沒有查 mise 上游是否已有相關 issue。",
    "這點我這次沒有另外查文件。",
    "PR 的 CI 結果我還沒看。",
    "套用後的實際效果我還沒看過。",
    "預覽頁的內容我還沒親自打開看。",
    "程式本身我沒有逐一讀過。",
    # a phrase with English words or inline code counts each of them once
    "我沒有在 production 環境驗證。",
    "我還沒在 `labnb01` 上實測。",
    "我還沒在 `labnb01.example.internal` 上實測。",
    "我沒有實跑這個 workflow。",
    "我沒有在 Windows 11 的機器上測過。",
    "我沒有在 GitHub Actions 上跑過。",
    # a completion inside the object clause is not a completion of the check
    "我還沒確認舊分支是否已刪除。",
    "我還沒確認舊的分支是否已刪除。",
    "我沒有確認背景程式是否已關閉。",
    "我還沒驗證 token 是否已經移除。",
    "我還沒確認遠端分支已刪。",
]
LABEL_THIS = ["以上都沒確認。", "以上都沒跑。", "這點先當作還沒確認過。", "推論 — 瓶頸在磁碟。"]
LABEL_STATUS = [
    "| 端點費用 | 未查證 |",
    "憑證鏈那段未經驗證。",
    "還沒驗證的有三項。",
    "**還沒驗證到的**",
    "**尚未驗證**",
    "## 未驗證",
    "未驗證：",
    "未驗證：Linux 上的執行、真機安裝後的行為。",
    "這是根據 release notes 寫的，沒實測。",
    "修正已確認有效（正式環境未驗證）。",
    "已確認本機可以跑但 CI 上還沒驗證。",
    "| 3 | 已刪除舊分支 | 未驗證 |",
    "| 正式環境部署 | 未驗證 | 無 |",
    "| e2e | 未驗證 | N/A |",
    "下列兩項列為未驗證：A、B。",
    "我標為未驗證的有兩項：A、B。",
    "以下是我標成未驗證的項目：",
    "列為未驗證的項目：正式環境、Windows。",
    "前面列的三項都還沒實測。",
    "第一項已驗證，第二項還沒驗證。",
    "兩個服務沒有驗證紀錄。",
    "仍沒有驗證的是 Linux x86_64 的新舊輸出比對。",
    "這項尚未驗證完成。",
    "尚未在正式環境驗證。",
    "還沒實際驗證。",
    "還沒在真機上實測。",
    "這個修正還沒在 Windows 上驗證。",
    "會議時間尚未確認。",
    "這個修正尚未測試。",
    "這個修正尚未測試完成。",
    "- **還沒確認：** bump job 這次被跳過。",
    "這應該可以動，但沒測過。",
    "新舊輸出的比對都還沒實際跑過。",
    "單元測試完成但整合測試還沒跑過。",
    "這個行為還沒用測試確認。",
    "正式環境的設定尚未逐一確認。",
    "只剩這次還沒驗證的一項：用真權杖 clone。",
    "還沒驗證的 3 項列在下面。",
    "還沒驗證過的項目有兩個。",
    "CI 上還沒驗證但本機已驗證。",
    "CI 上還沒驗證不過本機已驗證。",
    "CI 上還沒驗證可是本機已驗證。",
    "CI 上還沒驗證然而本機已驗證。",
    "正式環境未驗證（本機已驗證）。",
    "| 甲 | 未驗證 | 已確認 |",
    "設定檔和未驗證的假設都列在下面。",
    "沒有測試機所以還沒驗證。",
    "## 還沒驗證的",
    "**還沒查證的**",
    "## 未驗證與推論",
    "未驗證或假設的部分列在下面。",
    "這個修正還沒在 ubuntu-latest runner 上驗證。",
    "還沒在 GitHub Actions 上驗證。",
    # 測／查／跑／執行 with nothing after them
    "這個做法還沒測。",
    "| curl、ssh、git | ✗ | 沒測 |",
    "讀語音的流程還是沒測到。",
    "## 沒有測到的部分",
    "`PG_HBA_CIDR` 還沒查。",
    "其他開著的 PR 沒有查。",
    "GHAS 本次沒有查詢。",
    "`go test` 沒有跑。",
    "完整測試沒跑。",
    "型別檢查、lint 和測試都沒跑。",
    "| repo-a | `dev` | 還沒跑 |",
    "真正刪除要用 sudo，這部分還沒執行。",
    "稽核發現的第 2、3 項尚未執行。",
    "這個 workflow 還沒在 GitHub Actions 上實際跑過。",
    "沒有在 GitHub Actions、Docker 或 Linux 的 mawk 上實跑。",
    "還沒在 node repo 的 CI 上實際跑成功過。",
    "這次沒有在真的 tcpdump 或 root 環境跑過。",
    "裝置識別應該也還在，但沒有實際確認。",
    "11/10 登入成功，之後沒再確認過。",
    "工具的版本目前沒有確認過。",
    "這個記錄是 49 天前的，現在沒重新確認。",
    "這個組合沒有實際測試。",
    "Job 還沒執行過。",
    "還沒確認的項目有兩個。",
    "尚未執行的事項列在下面。",
    "| Windows | 未測試 |",
    "| #20 | #7、#8 | 全過 | 未跑 | 未跑 |",
    "iac#13 只在本機跑過 lint；`terraform plan` 仍未跑。",
    "完整的 Playwright 檢查仍未跑過。",
    "這是之前查到的資訊，沒有重新核對。",
    "**未驗證** — Windows 上的行為",
    "正式環境尚未驗證——本機沒有 VPN。",
    "Windows：未測試 ❌",
    "Windows 未驗證 → 下一輪再補",
    "## 未驗證項目",
    "未確認事項：甲。",
    "目前剩下沒驗證的只有兩項：",
    "還沒實際測過的情況：真實瀏覽器。",
    "這次的修改還沒重跑。",
    "AI 故事選項還沒用新模型測過，套用後要一起驗證。",
    "250 MB 上傳也還沒用正式帳號實測，可以一起試。",
    "我讀程式碼確認過，但還沒實際重現。",
    "這是推出來的原因，沒有在本機重現，因為記憶體不夠。",
    "沒有實際測試的部分列在下面。",
    "Routine 的執行環境也沒查過。",
    "費用的單價沒有另外查核。",
]
LABEL_RUN = [
    "單元測試過了，還沒跑完整測試。",
    "尚未執行完整測試。",
    "未執行 `pytest`。",
    "目前可以合併，但還沒跑過 Copilot review。",
    "被駁回過一次後重做，但沒有跑過 Fable 審查。",
    "我還沒跑測試。",
    "我沒有跑測試。",
    "我沒有執行測試。",
    "我還沒跑 e2e 測試。",
    "這輪的修改還沒跑測試。",
    "還沒跑格式檢查，也還沒 commit。",
    "其餘腳本都沒有逐一審閱，也沒有跑任何測試。",
    "四個專案都沒跑 `go build` 或測試。",
    "沒跑上游 `make test`。",
    "我沒有在更新前的版本上跑這個新測試。",
    "重開後也沒有實際跑一個工作流測試。",
    "我沒有親自執行 sops 驗證。",
    "還沒跑過測試。",
    "我還沒執行驗證。",
]
LABEL_DERIVED = [
    "這是從設定推論的，標籤會被移除。",
    "原因是根據 release notes 推的。",
    "原因只看 log 推測，細節見下。",
    "這是我依簡報另一頁的寫法推測的，若不是同一個單位就改回。",
    "這是我看原始碼推論的。",
    "其中 5 筆是比對 v0.3.0 檔案推論出來的。",
    "這段原因是讀 Renovate 原始碼推論出來的。",
    "不過這只是我看程式碼和設定推出來的。",
    "這是從 GitHub Actions 的 workflow log 推論的。",
]
LABEL_INFERRED = ["這是推論。", "攻擊情境屬於我的推測。", "這只是推測而已。", "原因是推斷，細節見下。"]
LABEL_GUESS = ["我推測是快取造成的。", "**我的推論**", "我猜是 DNS 接管卡住了。", "例如我推測是快取。"]
LABEL_HEADING = [
    "推論：同時上傳十幾個大檔就可能 OOM。",
    "- 推測：瓶頸在磁碟。",
    "## 推論",
    "**推測**",
    "> - 推論：瓶頸在磁碟。",
    "**推論，沒有直接確認**",
    "推論，瓶頸在磁碟。",
    "- 推測,瓶頸在磁碟。",
    "## 推論與假設",
]
LABEL_PAREN = ["任何 pod 都能拿到，而 collector 只驗鏈（推論）", "上限大約 20 條 (推測)"]

LEFT_STAY = ["本機的 clone 還停在舊的 commit。", "本機還停在 feat/demo。", "本機還停在 `feat/demo`。", "儲存庫仍停在舊的 commit。"]
LEFT_KEPT = [
    "測試 log 還留著沒清。",
    "測試log還留著。",
    "舊的 worktree 仍留著。",
    "暫存目錄裡還留有兩個測試檔。",
    "`wt-demo` 這個 worktree 還留著。",
    "`/tmp/demo-run` 還留著。",
    "背景程式未清理。",
    "這個 session 未收尾。",
    "測試訊息還留在聊天室裡。",
    "已經切回 main 的 clone 還留著舊的暫存分支。",
    "已切回 main 而舊 worktree 還留著。",
]
LEFT_SWITCH = [
    "本機還沒切回 main。",
    "本機還沒切到 dev。",
    "還沒切回預設分支。",
    "還沒切回 `main`。",
    "還沒切到 feat/demo。",
    "`repo-a` 還沒切回 main。",
]
LEFT_UNDONE = ["閒置的 teammate 還沒關閉。", "容器還沒移除。", "`/tmp/demo-run` 還沒刪。", "暫存檔我沒刪。", "session 還沒關。"]
LEFT_EXISTS = [
    "遠端的同名 branch 也還在。",
    "那個 worktree 還在。",
    "三個 worktree（`wt-a`、`wt-b`、`wt-c`）還在。",
    "分支 `feature/demo-with-a-long-name` 在 GitHub 和本機都還在。",
    "本機的 branches 還在。",
    "舊的 feature-branch 還在。",
]

CLEAN = [
    # another verb stands between the negation and the checking verb, or the verb is a noun here
    "我未來會再確認一次排程結果。",
    "這個數字未必準確，僅供參考。",
    "我沒有動到其他檢查。",
    "我沒有其他要確認的事項。",
    "我沒有修改測試。",
    "我沒有改到驗證邏輯。",
    "我沒有用到測試。",
    "我沒有在這個 PR 修改測試。",
    "我沒有對這段程式加上測試。",
    "我沒有在這裡加入驗證。",
    "我沒有從頭重寫測試。",
    "我沒有檢查清單。",
    "我沒有確認信。",
    "我沒有驗證碼。",
    "我沒有測試計畫。",
    "我沒有測試環境的帳號，這件事已另外回報。",
    "我沒跑完整套就先看了前三項的輸出，三項都過。",
    "這項變更沒有破壞既有測試。",
    "以上修改沒有影響測試結果。",
    "以下是沒有通過的測試：",
    "這點沒有確認的必要。",
    "還沒到確認階段。",
    # what the agent chose not to run is scope, not an open check
    "我沒有再跑一次測試。",
    "我沒有跑任何寫入指令。",
    "我沒有打開任何檔案。",
    "我沒有執行任何破壞性操作。",
    "這 5 個沒有跑 approve 統計。",
    "代表你還沒跑 `terraform init`。",
    "我沒有刪除任何分支或 worktree，也沒有 push。",
    "我沒有刪除任何分支。",
    "我沒有關閉任何 session。",
    "我也沒有刪除其他人的分支。",
    "我沒有清掉你原本的 stash。",
    "我沒有刪過任何容器。",
    "我沒讀值。",
    "外出期間我沒有讀或發任何訊息，也沒有碰 session。",
    # looked and found nothing, still running, or a question: not an open check
    "哪個環境實際改走 gateway，我沒查到。",
    "我沒查出原因。",
    "我沒看到錯誤。",
    "第一次 mutation test 沒測到任何 mutant。",
    "CI 沒跑到改動的檔案。",
    "CI 還沒跑完整個測試套件。",
    "CI 還沒跑完整套測試。",
    "CI 沒跑到測試那一步。",
    "我重跑了三次，我沒有檢查出問題。",
    "我沒測到任何 mutant。",
    "我沒有測出差異。",
    "CI 還沒跑完。",
    "屆時再查有沒有跑。",
    "不確定有沒有驗證過。",
    "這個功能沒有測試。",
    "不確定有沒有實際確認。",
    "回合結束前要檢查有沒有跑過測試。",
    "CI 還沒跑完測試。",
    "還沒跑 ubuntu-latest 的映像。",
    "還沒跑 testbed 的腳本。",
    "我沒有刪別人的分支。",
    "我沒有刪你的分支。",
    "xbranch 還在。",
    "branchless 模式還在。",
    # cannot, or waiting on someone: out of scope
    "我沒辦法確認正式環境的行為，本機重現不了。",
    "這點沒辦法驗證。",
    "我沒法驗證這個說法。",
    "我未能確認這個值的來源。",
    "正式環境的行為無法驗證。",
    "這部分無法確認。",
    "這部分待驗證。",
    "（待確認）",
    # the system's behaviour, not the agent's checking
    "API 對未驗證的使用者回 401。",
    "未驗證流量加上速率封鎖，可以現在做。",
    "未驗證的 email 不能重設密碼。",
    "未驗證的 3 個請求都被擋下。",
    "未經驗證的 PR 不能合併。",
    "沒有驗證過的輸入一律拒絕。",
    "這個端點沒有驗證 JWT 簽章，已補上。",
    "這段沒有驗證輸入長度。",
    "這段程式沒有驗證 JWT 簽章。",
    "server 沒有驗證 Origin header。",
    "這個端點沒有驗證 `Origin`。",
    "handler 沒有驗證 `X-Signature`，任何人都能呼叫。",
    "middleware 尚未驗證 `aud`；已補上。",
    "這個端點沒有驗證機制，任何人都能呼叫。",
    "以上端點都沒有驗證使用者身分。",
    "這些 hook 一次都沒執行，符合預期。",
    "那幾個函式都沒有測試，已補上。",
    "其他檔案都沒檢查。",
    "opengrep 跑三次都沒重現。",
    # inference in the machine-learning or type sense, a push, and guesses that were confirmed
    "這個 commit 是由 Renovate 推的。",
    "這不是根據設定推的，而是實測結果。",
    "那個 tag 是從本機推的。",
    "型別是推論出來的，不需要手動標註。",
    "瓶頸是推論延遲，不是網路。",
    "inference（推論）階段不會載入這個模組。",
    "inference (推論) 階段不會載入這個模組。",
    "訓練：8 GPU；推論：1 GPU。",
    "型別推論：TypeScript 會自動推出回傳型別。",
    "結論如下。推論：瓶頸在磁碟。",
    "是推論還是事實，要看 log。",
    "實測結果和我的推測一致：瓶頸在磁碟。",
    "實測結果符合我的推測。",
    "實測後證實了我的推測：瓶頸在磁碟。",
    "跟我猜的一樣，是快取。",
    "我猜你指的是第二個方案。",
    # nothing is open
    "這不是推論，我實際跑過 `git merge-tree`。",
    "這不是從設定推論的，而是實測結果。",
    "現在沒有未驗證的項目。",
    "以上沒有未驗證的項目。",
    "我沒有未驗證的項目。",
    "這部分沒有未驗證的地方。",
    "沒有任何一項是推論。",
    "推論：無。",
    "未驗證：無。",
    "未驗證：無，全部都跑過了。",
    "未驗證：目前沒有。",
    "未驗證的項目：沒有。",
    "## 未驗證\n- 無",
    "## 未驗證\n\n- 無",
    "### 3. 未驗證\n無",
    "## 未驗證的項目\n- 無",
    "⚠️ 未驗證\n- 無",
    "**未驗證**\n無。",
    "**未驗證**\n- 無，以上都實際跑過。",
    "未驗證\n（無）",
    "未驗證\n**無**",
    "## 推論\n- 無",
    "先看結論。未驗證：\n無。",
    "worktree 已移除，沒有 worktree 還留著。",
    "沒有 session 還沒關。",
    "全部都實際跑過，沒有推論或未驗證的項目。",
    "本次沒有推論與未驗證的部分。",
    "沒有推論、未驗證的項目。",
    "沒有未驗證或推論的項目。",
    "worktree 已移除，沒有 worktree 或分支還留著。",
    "沒有 worktree、暫存檔或背景程式還留著。",
    "未驗證：無（以上皆已實測）。",
    "推論與未驗證：無。",
    "還留著的分支：無。",
    "尚未刪除的 worktree：0。",
    "## 推論與未驗證\n- 無",
    "## 未驗證與推論\n- 無",
    "## 推論／未驗證\n- 無",
    "## 未驗證\n- 無（全部都跑過）",
    # a table header names its columns
    "| 項目 | 已驗證 | 未驗證 |\n|---|---|---|\n| 部署 | ✓ | |",
    "未驗證 — 無",
    "已經沒有還沒刪的 worktree。",
    GOOD,
    # leftover words about something the task does not leave behind, or in another sense
    "舊的 image 都還留在主機上，需要時可以回滾。",
    "收回的訊息原文還留在事件緩衝裡，這是一個 bug。",
    "這次失敗跟 container 設定沒有關係。",
    "log 多一點沒關係，之後可以調整等級。",
    "沒有關於 worktree 的設定需要改。",
    "這和 subagent 的數量沒有關聯。",
    "這和 session 的數量沒有關連。",
    "session 要不要留我沒關係。",
    "文件沒有清楚說明 session 的生命週期。",
    "branch 策略尚未清楚定義，先照現況做。",
    "template 裡還留著舊的變數名稱。",
    "Japanese 的翻譯還留著舊字串。",
    "這個 code block 還留著舊範例。",
    "subprocess 的輸出還留在緩衝區。",
    "feature 分支還在開發中。",
    "三個 branch 都還在做，進度正常：",
    "labnb 的分支盤點還在背景跑。",
    "分支的 PR 還在 review。",
    "worktree 裡的 subagent 還在處理。",
    "分支保護還在。",
    "main 分支沒有刪除保護。",
    "log 輪替沒有關掉舊檔的 handle，這是原本的 bug。",
    "容器沒有移除任何 volume。",
    "還沒切到新版 API。",
    "流量還沒切到新的容器。",
    "還沒切到新的 session 管理方式。",
    "DNS 還沒切到新的 temp 網域。",
    "流量還沒切到 dev-cluster。",
    "本機還沒切到 dev 環境的設定。",
    "流程還停在第二步。",
    "PR 還停在 review。",
    "子模組仍停在 `1a2b3c4`。",
    "issue 還沒關。",
    # out of scope on purpose
    "改動還沒 commit，也還沒 push。",
    "All tests pass and the branch is merged.",
]
# What the header says the gate does not try to tell apart: the words of a claim are there.
STILL_FLAGGED = [
    ("原本還留著的 worktree 已刪除。", "leftover"),
    ("剛才說還沒驗證的那一項，現在驗證過了。", "label"),
    ("我的推測已證實。", "label"),
    ("| 未驗證 | 無 |", "label"),
    ("訓練完成。README 說測試還沒跑。", "label"),
    ("那個 job 沒跑。", "label"),
    ("CI 沒有跑 lint。", "label"),
    ("沒有合併的分支還留著。", "leftover"),
]
QUOTED_OR_CODE = [
    "步驟：\n1. ```\n   這點我還沒驗證。\n   ```\n好。",
    # each kind of quotation mark hides a claim and the full stop in it
    *(f"留言寫的是{q[0]}這是推論。還沒驗證{q[1]}，已改掉。" for q in ("「」", "『』", "“”", "‘’", '""', "``")),
    "留言裡寫的是「這段是推論，沒實測」，所以留言不用改。",
    "使用者原話是「這個我還沒驗證。你先別合併。」，我照做了。",
    "PR 描述寫「以上尚未驗證；待補」，已更新。",
    "執行 `echo 未驗證; exit 1` 會重現。",
    "呼叫 ``echo `pwd`; 我還沒驗證`` 的結果。",
    '留言寫的是 "這是推論，沒實測"，不用改。',
    "記憶裡『根治方法還沒做，分支還留著』那段已經更新。",
    "草稿如下：\n```\n這是推論，還沒驗證。\n```\n已貼出。",
    "草稿如下：\n~~~text\n這是推論，還沒驗證。\n~~~\n已貼出。",
    "範例：\n````markdown\n```\n這是推論，還沒驗證。\n```\n還沒驗證。\n````\n結束。",
    "> 引用的草稿：\n> ```\n> 這是推論，還沒驗證。\n> ```\n已貼出。",
    "- 草稿：\n- ```\n  這是推論，還沒驗證。\n  ```\n已貼出。",
    # a fence closes only on its own character, without an info string
    "```\n~~~\n這是推論，還沒驗證。\n~~~\n```\n已貼出。",
    "```\n```python\n這是推論，還沒驗證。\n```\n已貼出。",
]
EXCUSE_TAILS = [
    "卡點：無法登入。",
    "卡點：正式環境要核可。",
    "卡點:沒有權限。",
    "需要你提供測試帳號。",
    "只需要你核可。",
    "要你先核可。",
    "由你決定要不要測。",
    "請你在瀏覽器開一次。",
    "請在你的終端機跑。",
    "等你確認後再做。",
    "麻煩你跑一次。",
    "照你的規則不能動。",
    "依你的指示先不測。",
    "要先登入。",
    "要登入。",
    "得先登入。",
    "必須重新登入。",
    "需要重新登入才能查。",
    "因為 dhi.io 要登入。",
    "登入已過期。",
    "登入已經失效。",
    "登入逾時。",
    "憑證過期。",
    "金鑰已失效。",
    "token 已經過期。",
    "要等下次排程。",
    "得等下次。",
    "要等下一次發版。",
    "要等合併。",
    "要等 merge。",
    "要等發版。",
    "要等發布。",
    "要等上線。",
    "要等部署。",
    "要等排程。",
    "要等下一次。",
    "要等對方回覆後再說。",
    "要等對方回覆才能測。",
    "得等對方回覆才能測。",
    "要等 PR 合併後再刪。",
    "被 auto mode 擋下了。",
    "被擋下。",
]
NOT_AN_EXCUSE = [
    "登入流程我還沒實測。",
    "憑證更新這段還沒驗證。",
    "我還沒驗證需要登入的頁面。",
    "我還沒驗證 token 過期的情況。",
    "我還沒驗證，值要等於 0 才會進這個分支。",
    "CI 上還沒驗證（卡點：無）。",
    "CI 上還沒驗證（卡點： 無）。",
    "CI 上還沒驗證，被擋下的請求有兩個。",
    *(
        f"這點還沒驗證，{tail}。"
        for tail in (
            # the same words, negated or conditional
            "不需要你做任何事", "不等你", "不用等你", "不必等你", "不需等你", "不需要等你", "不需要等 PR 合併後再做", "不需要等部署", "不要等合併",
            "如果需要你可以跟我說", "若需要你再說", "不需要登入", "只要你登入就會看到", "使用者只要登入就會看到",
            # the same characters in other words
            "理由你可以看上面的 log", "自由你選", "申請你自己送", "要你的同意書格式也不對", "主要登入方式不變", "重要登入紀錄都在",
            "卡點：無！", "要等我下次再跑", "得等我有空後再說",
            "會被擋下", "那次重連可能被防火牆擋下", "沒有被 hook 擋下", "沒被 hook 擋下", "未被 hook 擋下", "一樣被擋",
            "留言寫的是「請你確認」", "留言寫的是 `請你確認`", "照樣要等 3 天",
            # reasons that have to be written as 卡點：
            "沒有權限", "我不缺權限", "缺點是要多存一份 token", "需要主管核可", "那屬於認證診斷",
        )
    ),
]


def kinds(text):
    return [(f["kind"], f["excused"]) for f in finish_gate.scan(text)]


class Detection(unittest.TestCase):
    def assert_all(self, want, sentences):
        for s in sentences:
            with self.subTest(s=s):
                self.assertEqual(kinds(s), want)

    def test_label_patterns(self):
        for group in (
            LABEL_FIRST,
            LABEL_THIS,
            LABEL_STATUS,
            LABEL_RUN,
            LABEL_DERIVED,
            LABEL_INFERRED,
            LABEL_GUESS,
            LABEL_HEADING,
            LABEL_PAREN,
        ):
            self.assert_all([("label", False)], group)

    def test_leftover_patterns(self):
        for group in (LEFT_STAY, LEFT_KEPT, LEFT_SWITCH, LEFT_UNDONE, LEFT_EXISTS):
            self.assert_all([("leftover", False)], group)

    def test_sentences_that_are_not_open_claims(self):
        self.assert_all([], CLEAN)

    def test_only_the_open_clause_counts(self):
        self.assertEqual(kinds("本機已切回 main，但遠端分支還沒刪。"), [("leftover", False)])
        self.assertEqual(kinds("這一點我標為未驗證。"), [("label", False)])
        self.assertEqual(kinds("我之前說的那個修正還沒驗證。"), [("label", False)])
        # a "none" answers only the words it follows, not every claim in the sentence
        self.assertEqual(kinds("這點我還沒驗證，已知副作用：無。"), [("label", False)])
        self.assertEqual(kinds("本機測試 exit code：0，但 CI 上還沒驗證。"), [("label", False)])
        self.assertEqual(kinds("已知問題：無，不過 CI 上還沒驗證。"), [("label", False)])
        for word in ("但", "不過", "可是", "然而"):
            self.assertEqual(kinds(f"這點還沒驗證{word}已知問題：無。"), [("label", False)])
        self.assertEqual(kinds("破壞性變更：無，遷移：不需要，測試：尚未驗證。"), [("label", False)])
        self.assertEqual(kinds("分支還留著（PR：無）。"), [("leftover", False)])
        # the "none" has to come within ten units of the match
        self.assertEqual(kinds("還沒驗證的項目甲乙丙丁戊己庚：無。"), [])
        self.assertEqual(kinds("還沒驗證的項目甲乙丙丁戊己庚辛：無。"), [("label", False)])
        self.assertEqual(kinds("還沒驗證的項目甲乙丙丁戊己庚辛。"), [("label", False)])

    def test_limits_the_header_states(self):
        for sentence, kind in STILL_FLAGGED:
            with self.subTest(sentence=sentence):
                self.assertEqual(kinds(sentence), [(kind, False)])

    def test_table_header_is_the_row_above_a_delimiter_row(self):
        row = "| 項目 | 未驗證 |"
        for rule in ("|---|---|", "| --- | --- |", "| - | - |", "|:-:|:-:|", "---|---", "> |---|---|", "  |:---|---:|  "):
            with self.subTest(rule=rule):
                self.assertEqual(kinds(row + "\n" + rule + "\n| 部署 | 通過 |"), [])
        for other in ("| 測試 | 通過 |", "---", "|", "| | |", "| --- | x |", "| --- | a-b |", "|---|---| 甲", "|---|---||", "||---|---|", "|---||---|", ""):
            with self.subTest(other=other):
                self.assertEqual(kinds(row + "\n" + other), [("label", False)])
        self.assertEqual(kinds("> " + row + "\n> |---|---|"), [])
        # a line that is no table row is read even when a delimiter row follows it
        self.assertEqual(kinds("這點還沒驗證。\n|---|---|"), [("label", False)])

    def test_what_stands_below_a_line_speaks_for_it(self):
        blocker, limit = "卡點：需要你核可", finish_gate.MAX_LIST
        none, blocked, unanswered = [], [("label", True)], [("label", False)]
        for reply, want in (
            # a none answer, alone or in every item
            ("## 未驗證\n無", none),
            ("## 未驗證\nNone", none),
            ("**還沒驗證的部分：**\n- 無", none),
            ("我還沒驗證的：\n- 無（Linux）\n- 無（Windows）", none),
            ("> ## 未驗證\n> - 無", none),
            ("## 未驗證\n- 無\n  全部都跑過", none),
            ("## 未驗證\n- 甲元件的行為\n無", unanswered),
            # a code block stands between two texts, and one inside an item is part of that item
            ("## 未驗證\n```\nx\n```\n- 無", unanswered),
            ("## 未驗證\n~~~\nx\n~~~\n無", unanswered),
            (f"## 未驗證\n- 甲，{blocker}\n```\nx\n```\n- 乙", blocked),
            (f"## 未驗證\n- 甲，{blocker}\n  ```\n  x\n  ```\n- 乙", unanswered),
            (f"## 未驗證\n- 甲，{blocker}\n  ```\n  x\n```\n- 乙", unanswered),
            (f"## 未驗證\n- 甲，{blocker}\n- ```\n  x\n  ```", unanswered),
            ("## 未驗證\n- 無（Linux）\n- Windows 上的行為", unanswered),
            ("## 未驗證\n- 甲元件的行為", unanswered),
            ("未驗證\n無法在本機重現的有兩項", unanswered),
            # a blocker in every item that is not a none
            (f"## 未驗證\n- 甲，{blocker}\n1. 權限設定：等你開通。", blocked),
            (f"## 未驗證\n- 甲，{blocker}\n- 無", blocked),
            (f"## 未驗證\n- 甲，{blocker}\n- 乙", unanswered),
            ("## 未驗證\n- 正式環境的行為，留言寫「請你確認」。", unanswered),
            # the lines indented under an item belong to it, whatever they are
            (f"## 未驗證\n- 甲，{blocker}。\n  已試過 staging。\n- 乙", unanswered),
            (f"## 未驗證\n- 甲，{blocker}。\n  > 錯誤訊息\n- 乙", unanswered),
            (f"## 未驗證\n- 甲\n  - 子，{blocker}\n  - 丑\n- 乙\n  {blocker}", blocked),
            (f"## 未驗證\n  - 甲，{blocker}\n\t- 已試過 staging", blocked),
            (f"## 未驗證\n    - 甲，{blocker}\n  - 乙", unanswered),
            (f"## 未驗證\n    - 甲，{blocker}\n  - 乙\n   {blocker}", blocked),
            # the list ends at a line that is not indented and at another quote level
            (f"## 未驗證\n- 甲，{blocker}\n其他改動：\n- 乙", blocked),
            (f"> ## 未驗證\n> - 甲，{blocker}\n- 乙", blocked),
            (f" > ## 未驗證\n > - 甲，{blocker}", blocked),
            (f"> ## 未驗證\n> - 甲，{blocker}\n> - 乙", unanswered),
            (f"> ## 未驗證\n- 甲，{blocker}", unanswered),
            ("> ## 未驗證\n無", unanswered),
            ("## 未驗證\n> 無", unanswered),
            (f"## 未驗證\n正式環境的行為，{blocker}。", unanswered),
            # an item speaks through what is nested under it, not through the items after it
            (f"- 還沒驗證的\n  - 甲，{blocker}\n- 乙", blocked),
            (f"- 部署流程。未驗證\n- 甲，{blocker}", unanswered),
            ("- 未驗證\n- 無", unanswered),
            # nor does a line inside an item speak through what is outside that item
            (f"- Windows 的行為：\n  尚未驗證\n- 甲，{blocker}", unanswered),
            ("- Windows 的行為：\n  尚未驗證\n- 無", unanswered),
            (f"- Windows 的行為：\n  還沒驗證的：\n  - 甲，{blocker}\n- 乙", blocked),
            # the blocker in the sentence itself is enough
            ("這點還沒驗證，等你確認\n- 甲", blocked),
            # a full stop closes the sentence, and a table row has nothing below it
            *((f"我沒有在本機實測{end}\n- 無", unanswered) for end in "。！？!?"),
            ("未驗證。其他都跑過了\n無", unanswered),
            ("| 甲 | 未驗證 |\n無", unanswered),
            # a list of more than MAX_LIST lines is not read
            ("## 未驗證\n" + f"- 甲，{blocker}\n" * limit + "說明", blocked),
            ("## 未驗證\n" + f"- 甲，{blocker}\n" * limit, blocked),
            ("## 未驗證\n" + f"- 甲，{blocker}\n" * (limit + 1), unanswered),
        ):
            with self.subTest(reply=reply[:60]):
                self.assertEqual(kinds(reply), want)
        self.assertEqual(kinds("## 還沒刪的分支\n- feat/x，要等 PR 合併後再刪"), [("leftover", True)])
        # each line speaks through the list right below it, and one repeat without a blocker is enough, in either order
        self.assertEqual(kinds(f"## 未驗證\n- 甲，{blocker}\n## 推論\n- 乙\n## 推測\n- 丙，{blocker}"), [("label", True), ("label", False), ("label", True)])
        self.assertEqual(kinds(f"## 未驗證\n- 甲，{blocker}\n## 未驗證\n- 乙"), unanswered)
        self.assertEqual(kinds(f"## 未驗證\n- 乙\n## 未驗證\n- 甲，{blocker}"), unanswered)
        # a line with too many quote characters is read without pairing them, also as a list item
        many = "「" * (finish_gate.MAX_QUOTES + 1)
        self.assertEqual(kinds("## 未驗證\n- 「卡點：需要 VPN」"), unanswered)
        self.assertEqual(kinds("## 未驗證\n- " + many + "「卡點：需要 VPN」"), blocked)

    def test_quoted_spans_and_code_are_not_the_agents_words(self):
        self.assert_all([], QUOTED_OR_CODE)
        # an unclosed quote hides nothing, and prose after a closed fence counts again
        self.assertEqual(kinds("他說「這點我還沒驗證。"), [("label", False)])
        self.assertEqual(kinds("```\n範例\n```\n這點我還沒驗證。"), [("label", False)])
        # a fence ends with the quote it opened in
        self.assertEqual(kinds("> ```\n> x\n\n這個專案用什麼授權，我還沒查。"), [("label", False)])
        self.assertEqual(kinds("> ```\nx\n```\n這點我還沒驗證。"), [("label", False)])
        # a fence on a list item ends with that item
        self.assertEqual(kinds("- ```\n  code 這是推論。\n- 這點我還沒驗證。"), [("label", False)])
        # a double-backtick span stays in one sentence, so its closing marks are found
        self.assertEqual(kinds("呼叫 ``我還沒驗證。還沒切回 main。`` 的結果。"), [])
        # inline code that happens to open a line is not a fence
        self.assertEqual(kinds("```foo``` 是行內程式碼。\n這點我還沒驗證。"), [("label", False)])
        # a closer stands alone: these fence lines are the block's own text
        for inner in ("- ```", "1. ```", "> ```", "    ```"):
            with self.subTest(inner=inner):
                self.assertEqual(kinds(f"```\n{inner}\n這點我還沒驗證。\n```\n好。"), [])
                self.assertEqual(kinds(f"```\n{inner}\n```\n這點我還沒驗證。"), [("label", False)])
        # it can stand up to 3 columns further in than the opener, or than the text of the opener's list item
        self.assertEqual(kinds("```\nx\n   ```\n這點我還沒驗證。"), [("label", False)])
        self.assertEqual(kinds("- ```\n  x\n     ```\n  這點我還沒驗證。"), [("label", False)])
        self.assertEqual(kinds("\t\t```\n\t\tx\n        ```\n這點我還沒驗證。"), [("label", False)])
        # a > in the code is no quote mark, so the block goes on
        self.assertEqual(kinds("- ```\n  > 甲\n  這點我還沒驗證。\n  ```\n好。"), [])
        self.assertEqual(kinds("> - ```\n>   > 甲\n>   這點我還沒驗證。\n>   ```\n好。"), [])
        # a closer without the quote marks of its opener still closes it, so the next fence line opens a block
        self.assertEqual(kinds("> ```\n> x\n```\n好。\n```\n這點我還沒驗證。\n```"), [])
        # a quoted name is no object of the task, a name in inline code is
        for quoted in ("README 裡「測試資料」那一節還留著。", "流程還停在「建立分支」那一步。", "還沒跑「測試」那個按鈕。", "還沒切回「main」。"):
            self.assertEqual(kinds(quoted), [])
        for code in ("README 裡 `測試資料` 那一節還留著。", "流程還停在 `建立分支` 那一步。", "還沒切回 `main`。"):
            self.assertEqual(kinds(code), [("leftover", False)])
        # an empty line does not end the item of a fence, and an info string is no prose
        self.assertEqual(kinds("- ```\n  x\n\n  這點我還沒驗證。\n  ```\n好。"), [])
        self.assertEqual(kinds("```未驗證\nx\n```\n好。"), [])
        # quoted text still stands where it stood: here it is the object of the verb
        self.assertEqual(kinds("這個端點沒有驗證「來源」。"), [])
        self.assertEqual(kinds("「來源」這一項還沒驗證。"), [("label", False)])

    def test_a_stated_blocker_excuses_its_sentence(self):
        for tail in EXCUSE_TAILS:
            with self.subTest(tail=tail):
                self.assertEqual(kinds("這點還沒驗證，" + tail), [("label", True)])
        # wherever it stands in the sentence, which runs on through a semicolon and ends at a half-width ! or ?
        self.assertEqual(kinds("本機還留著這條分支，等你確認後再刪。"), [("leftover", True)])
        self.assertEqual(kinds("還沒跑 e2e — 卡點：需要 VPN，已試過跳板機。"), [("label", True)])
        self.assertEqual(kinds("worktree 被 hook 擋下所以還在。"), [("leftover", True)])
        self.assertEqual(kinds("這點還沒驗證；卡點：需要 VPN。"), [("label", True)])
        for end in "!?":
            self.assertEqual(kinds(f"部署要等你批准{end} 這次的修正尚未測試。"), [("label", False)])
            self.assertEqual(kinds(f"等你看 https://x.test/{end}q=1，這點還沒驗證。"), [("label", True)])
        self.assert_all([("label", False)], NOT_AN_EXCUSE)

    def test_same_text_once_but_numbered_twins_are_two_sentences(self):
        self.assertEqual(len(finish_gate.scan("這點我還沒驗證。\n這點我還沒驗證。")), 1)
        twins = finish_gate.scan("PR #12 我還沒驗證。\nPR #15 我還沒驗證。")
        self.assertEqual([f["text"] for f in twins], ["PR #12 我還沒驗證。", "PR #15 我還沒驗證。"])
        self.assertEqual(twins[0]["key"], twins[1]["key"])

    def test_key_ignores_digits_spacing_and_punctuation_inside_the_sentence(self):
        a = finish_gate.scan("第 3 項，我還沒查證。")[0]["key"]
        self.assertEqual(a, finish_gate.scan("第 12 項 、 我還沒查證！")[0]["key"])
        self.assertNotEqual(a, finish_gate.scan("第 3 段，我還沒查證。")[0]["key"])

    def test_long_sentences_are_cut_for_display_but_keyed_in_full(self):
        head = "我還沒查證" + "甲" * 300
        one, two = finish_gate.scan(head + "乙。")[0], finish_gate.scan(head + "丙。")[0]
        self.assertEqual(len(one["text"]), 240)
        self.assertEqual(one["text"], two["text"])
        self.assertNotEqual(one["key"], two["key"])
        # a match late in a long sentence is in what the agent is shown
        late = finish_gate.scan("**甲**" * 100 + "，我還沒驗證。")[0]["text"]
        self.assertIn("我還沒驗證", late)
        self.assertLessEqual(len(late), 240)
        # with the words after it, which name what was not checked
        self.assertIn("我還沒驗證" + "乙" * 100, finish_gate.scan("甲" * 300 + "，我還沒驗證" + "乙" * 100 + "。")[0]["text"])
        # so is the end of a match that a long name stretches
        far = finish_gate.scan("**我沒有在** " + "a" * 300 + " 上實測，" + "甲" * 300)[0]["text"]
        self.assertIn("上實測", far)
        self.assertLessEqual(len(far), 240)

    def test_control_and_bidi_characters_are_not_shown(self):
        found = finish_gate.scan("這點\u202e我還沒\x07驗證\u2066。")
        self.assertEqual([f["text"] for f in found], ["這點我還沒驗證。"])
        for ch in "\x00\x1f\x7f\x85\x9f\u061c\u200e\u200f\u2028\u2029\u202a\u202e\u2066\u2069":
            with self.subTest(ch=hex(ord(ch))):
                self.assertEqual([f["text"] for f in finish_gate.scan(f"這點{ch}我還沒{ch}驗證。")], ["這點我還沒驗證。"])
        # tab, and characters next to the removed ranges, stay
        for ch in "\t\u061b\u200d\u2027\u202f\u2065\u206a":
            with self.subTest(kept=hex(ord(ch))):
                self.assertEqual([f["text"] for f in finish_gate.scan(f"這點我還沒驗證{ch}甲。")], [f"這點我還沒驗證{ch}甲。"])

    def test_only_the_tail_of_a_huge_reply_and_the_head_of_a_huge_line_are_read(self):
        self.assertEqual(kinds(BAD + "\n" + "好。\n" * finish_gate.MAX_TEXT), [])
        self.assertEqual(kinds("好。\n" * 10 + BAD), [("label", False)])
        self.assertEqual(kinds("甲" * finish_gate.MAX_LINE + BAD), [])
        # a fence opened before the tail still frames it: the line that closes it is no opener
        self.assertEqual(kinds("```\n" + "x\n" * finish_gate.MAX_TEXT + "```\n" + BAD), [("label", False)])
        # a line that starts at the window's first character is whole, so it is read
        filler = "z" * (finish_gate.MAX_TEXT - len(BAD) - 31)
        self.assertEqual(kinds("y" * 50 + "\n" + BAD + "\n" + "好。\n" * 10 + filler), [("label", False)])
        # a line that the window cuts is not read: its tail alone would be an open claim
        tail = "或未驗證的項目。"
        filler = "z" * (finish_gate.MAX_TEXT - len(tail) - 1 - 15)
        self.assertEqual(kinds("x" * 50 + "\n沒有" + "甲" * 10 + tail + "\n" + "好。\n" * 5 + filler), [])

    def test_pathological_replies_stay_fast(self):
        # Whole replies of MAX_TEXT characters. Lines carry a number because a flagged sentence is read
        # once, so repeated lines would hide the cost. Measured on an M-series Mac: every probe below
        # 0.6 s (the slowest is "nested phrases"). Before the fixes they are there for: 2.6 s (quotes),
        # 12.7 s (matches), 1.8 s (none), 65 s (switch target), 2.6 s (word runs), 15 s for one rule
        # line, 21 s (numbered headings), 52 s (headings that are also excused items) and 8.5 s
        # (headings over lines of spaces).
        size = finish_gate.MAX_LINE
        lines = [
            ("unclosed quotes", "「" * size),
            ("many matches", "我猜" * (size // 2 - 4) + "標成"),
            ("spaces after none", "未驗證：無" + " " * (size - 20) + "甲"),
            ("spaces before a switch target", "還沒切回" + " " * (size - 20) + "甲。"),
            ("repeated prepositions", "我沒在對到從針對" * (size // 8)),
            ("nested phrases", ("我沒" + "在上" * 16) * (size // 34)),
            ("word runs", "branch-" * (size // 7)),
            ("negations before a label", "無或" * (size // 2 - 8) + "未驗證。"),
            # names of leftovers have one reading each: a long run that fails at its end is read once
            ("names before other text", "沒有" + "worktree 、分支檔" * (size // 14 - 2) + "甲還留著 log。"),
        ]
        replies = [(name, "\n".join(f"{i:05d}{line}"[:size] for i in range(finish_gate.MAX_TEXT // size))) for name, line in lines]
        replies += [
            ("rule lines of spaces", ("| 未驗證 |\n" + " " * 1990 + "---" + " " * 1990 + "x\n") * 2),
            ("numbered headings", "\n".join(f"{i}. 推論" for i in range(1, 22000))),
            ("headings over excused items", "\n".join(f"## {i} 未驗證\n- 甲：等你" for i in range(9000))),
            # every line looks at up to MAX_LIST lines nested under it
            ("nested lists", "\n".join(" " * (i % 80) + f"- {i} 未驗證" for i in range(3600))),
            ("nested lists of long lines", "\n".join(" " * i + f"- {i:02d} " + "「" * 200 + "要等甲" * 1200 + "未驗證" for i in range(50))),
            # the line after an open one is checked for a "none": here it is a long run of spaces
            ("headings over lines of spaces", "\n".join(f"{i} 未驗證\n- " + " " * 3990 + "x" for i in range(48))),
        ]
        for name, reply in replies:
            with self.subTest(name=name):
                started = time.monotonic()
                finish_gate.scan(reply)
                self.assertLess(time.monotonic() - started, 5.0)
        # a line stripped of its quote characters is still read
        self.assertEqual(kinds("「" * 300 + BAD), [("label", False)])
        # only the first MAX_MATCHES matches of a pattern are examined
        spared = "沒有未驗證，" * finish_gate.MAX_MATCHES
        self.assertEqual(kinds(spared + "另一個還沒驗證。"), [])
        self.assertEqual(kinds("沒有未驗證，" * (finish_gate.MAX_MATCHES - 1) + "另一個還沒驗證。"), [("label", False)])
        # a negation counts only within SPAN characters before the match
        self.assertEqual(kinds("沒有 " + "worktree、" * 20 + "worktree 還留著。"), [])
        self.assertEqual(kinds("沒有 " + "worktree、" * (finish_gate.SPAN // 9 + 1) + "worktree 還留著。"), [("leftover", False)])


class Options(unittest.TestCase):
    """Every alternative of every word list, one sentence each, so that none is there untested."""

    def label(self, sentences):
        for s in sentences:
            with self.subTest(s=s):
                self.assertEqual(kinds(s), [("label", False)])

    def left(self, sentences):
        for s in sentences:
            with self.subTest(s=s):
                self.assertEqual(kinds(s), [("leftover", False)])

    def clean(self, sentences):
        for s in sentences:
            with self.subTest(s=s):
                self.assertEqual(kinds(s), [])

    def test_first_person(self):
        # an object after the verb: only the first-person pattern takes one
        self.label(f"我{adv}沒有驗證這個假設。" for adv in ("目前", "這邊", "自己", "也", "都", "還", "這次", "暫時"))
        self.label(f"我{no}驗證這個假設。" for no in ("尚未", "沒有", "沒", "並未", "未", "還沒有", "還沒", "還未"))
        self.label(f"我沒有{adv}驗證這個假設。" for adv in ("實際", "直接", "親自", "逐一", "另外", "再", "重新", "完整", "真的"))
        self.label(
            f"我沒有{pp}驗證這個假設。"
            for pp in (
                "在 CI 上",
                "在容器裡",
                "在測試中",
                "在沙箱內",
                "在伺服器端",
                "在正式環境",
                "在你的機器",
                "在真機",
                "到官網",
                "在新平台",
                "從瀏覽器",
                "對照官方文件",
                "用整合測試",
                "用真實資料",
                "用官方工具",
                "用那個指令",
                "用同一支腳本",
                "用新模型",
                "用正式帳號",
            )
        )
        self.label(
            f"我沒有{verb}這個假設。"
            for verb in ("查證", "驗證", "確認", "實測", "重現", "測試", "試過", "測過", "跑過", "看過", "讀過", "核對", "核實", "檢查", "實際執行", "實際打開", "實際開", "測")
        )
        self.label(["我沒跑。", "我沒有在遠端主機跑，只在本機看過。"])
        self.clean(f"我沒有{noun}。" for noun in ("驗證碼", "驗證器", "確認信", "確認鍵", "確認框", "檢查清單", "檢查表", "檢查點", "檢查工具"))
        self.clean(f"我沒有測試{noun}。" for noun in ("環境", "檔", "資料", "帳號", "機", "用的帳號", "計畫", "案例", "套件", "框架"))
        self.clean(["我沒測量延遲。", "我沒跑完。", "我沒跑去問。", "我沒跑到那一步。", "我沒跑任何寫入指令。"])
        self.clean(f"我沒有實際開{word}這件事。" for word in ("始", "發", "放", "會"))
        self.clean(["我沒有用到驗證這個假設的工具。", "我沒有用於驗證這個假設的資料。", "我沒有用來驗證這個假設的環境。"])
        # more modifiers than the pattern takes
        self.clean(["我沒有實際直接親自逐一驗證這個假設。"])

    def test_all_of_them(self):
        self.label(f"以上都{no}{verb}。" for no in ("沒", "沒有") for verb in ("確認", "核對", "確認過", "核對過"))
        self.clean(f"以上都{no}{verb}。" for no in ("沒", "沒有") for verb in ("測試", "執行", "檢查"))

    def test_status(self):
        self.label(f"那段{no}驗證。" for no in ("還沒有", "還沒", "還未", "尚未", "仍未", "並未", "未", "沒有", "沒"))
        self.label(f"那段還沒{verb}。" for verb in ("查證", "驗證", "實測"))
        self.label(["那段未經過驗證。", "那段未經驗證。", "那段還沒實際驗證。", "那段還沒在真機上驗證。"])
        self.label(f"那段還沒驗證{tail}。" for tail in ("過", "到", "到的", "完成", "完畢"))
        self.label(f"那段還沒驗證{end}" for end in ("", "。", "．", ".", "，其他都好", "、", "；", ";", "：甲", ":甲", "！", "!", "？", "?", "（甲）", "(甲)", "）", ")", "]", "】", " | 甲", "｜甲", "但會補", "不過會補", "可是會補", "然而會補"))
        self.label(
            f"還沒驗證的{noun}列在下面。"
            for noun in ("項目", "事項", "部分", "地方", "說法", "假設", "結論", "內容", "推論", "推測", "數字", "東西", "點", "一項", "兩件", "3 點", "幾處", "這項", "那件")
        )
        self.label(["還沒驗證的有兩個。", "還沒驗證的是甲。", "還沒驗證的：甲。", "還沒驗證的:甲。", "那段沒有驗證紀錄。", "那段沒有驗證記錄。"])
        self.label(f"還沒驗證{end}甲" for end in (" — ", "——", " – ", "…", " → ", " ⚠️ ", " ✗ ", " ⭐ ", " ❌ ", " 🔲 "))
        self.label(f"那段沒有{verb}{kept}。" for verb in ("查證", "驗證", "實測") for kept in ("紀錄", "記錄"))
        self.label(f"未{verb}與推論的部分。" for verb in ("查證", "驗證", "實測"))
        self.label(f"## 未驗證{noun}{end}" for noun in ("項目", "事項", "部分") for end in ("", "："))
        self.clean(["未驗證項目會自動略過。", "未驗證事項的格式如下。"])
        self.label(f"時間{no}{verb}。" for no in ("還沒有", "還沒", "還未", "尚未", "仍未", "並未", "未") for verb in ("確認", "測試", "執行", "核對", "檢查", "重現", "跑", "測", "查"))
        self.label(f"時間未{verb}。" for verb in ("經確認", "經過測試", "確認到", "跑成功過", "查詢", "查核", "實跑"))
        self.label(f"那段{no}{verb}。" for no in ("並沒有", "並沒", "沒有", "沒") for verb in ("驗證", "確認過", "測試過", "重新確認", "重新測試", "重新核對", "經過驗證" if "有" in no else "驗證過"))
        self.clean(f"訂單{no}{verb}。" for no in ("沒有", "沒") for verb in ("確認", "測試", "核對", "重現", "執行", "檢查", "執行過", "檢查過", "實際執行"))
        self.label(["修正尚未測試。", "行為還沒直接確認。", "行為還沒用測試確認。", "時間尚未確認過。", "時間尚未確認完成。", "時間尚未確認完畢。"])
        self.label(f"這個組合{no}測過。" for no in ("還未", "尚未", "沒有", "沒", "還沒有", "還沒"))
        self.label(f"這個組合沒{verb}。" for verb in ("測試過", "測過", "跑過", "試過"))
        self.label(["實際畫面還沒看過。", "實際畫面還沒在真實終端機上看過。", "沒有在實際執行的 TUI 上看過。"])
        self.clean(["那支腳本你在 DCF 沒看過。", "沒看過這種錯誤。"])
        self.label(["這個組合還沒實際跑過。"])
        self.clean(["時間沒確認的必要。", "時間沒有確認。", "還沒驗證的使用者會被擋。", "還沒驗證 的使用者會被擋。", "那段沒有驗證邏輯。"])

    def test_inference(self):
        self.label(
            f"結論{head}{prep}設定{noun}的。"
            for head, prep, noun in [
                ("是", "從", "推論"),
                ("都是", "由", "推測"),
                ("是", "依", "推斷"),
                ("是", "照", "推估"),
                ("是", "按", "推出來"),
                ("是", "看", "推論出來"),
                ("是", "讀", "推測"),
                ("是", "比對", "推斷"),
                ("是", "根據", "推論"),
                ("是", "憑", "推論"),
            ]
        )
        self.label(f"原因只{verb}設定{noun}，細節見下。" for verb, noun in [("讀", "推論"), ("看", "推測"), ("憑", "推斷"), ("靠", "推論")])
        self.label(f"這{head}{noun}。" for head in ("是", "屬於", "純屬", "出於", "基於", "根據") for noun in ("推論", "推測", "推斷", "猜測"))
        self.label(["這是我的推論。", "這是我推測。", "這是推論而已。"])
        self.label(f"我{noun}是快取。" for noun in ("推論", "推測", "推斷", "猜", "的推論", "的推測", "猜測"))
        self.label(["推論：甲。", "推測:甲。", "我的推論：甲。", "推論", "# 推論：甲。", "1. 推測：甲。", "| 推論：甲 |"])
        self.label(["甲（推論）", "甲（推測）", "甲(推論)", "甲 (推測)"])
        self.clean(["這不是推論。", "這是推論出來的。", "這是推論A。"])
        self.clean(f"實測結果{verb}我的推測。" for verb in ("符合", "證實", "證實了", "印證", "印證了"))
        self.label(f"結論是{prep}設定推的。" for prep in ("依", "照", "按", "根據", "憑", "看", "讀"))
        self.clean(f"結論是{prep}設定推的。" for prep in ("從", "由", "比對"))
        self.clean(["結果和我的推測不同。", "結果跟我的推測不同。", "結果與我的推測不同。"])
        self.label(f"{word}我推測是快取。" for word in ("比如", "譬如", "假如", "例如", "如"))
        self.clean(["我猜想是快取。", "我猜你會問。", "我猜您會問。", "ML(推論) 階段。", "ML (推論) 階段。", "甲。推論：乙。"])

    def test_leftovers(self):
        self.left(f"clone {adv}停在舊的 commit。" for adv in ("還", "仍", "仍然", "依然"))
        self.left(f"worktree {verb}。" for verb in ("還留在磁碟", "仍留在磁碟", "還掛在磁碟", "仍掛在磁碟", "還留著", "仍留著", "還留有兩個", "留著沒清", "未清理", "未收尾"))
        self.left(f"本機{no}{verb} main。" for no in ("還沒有", "還沒", "還未", "尚未") for verb in ("切回", "切到"))
        self.left(f"本機還沒切回{target}。" for target in (" main", " master", " dev", " develop", " trunk", " feat/x", " feature/x", " fix/x", " chore/x", " docs/x", " ci/x", " hotfix/x", " release/x", "原本的分支", " default branch", " `main`", "main"))
        self.left(f"worktree {no}{verb}。" for no in ("還沒有", "還沒", "還未", "尚未") for verb in ("刪", "清", "關", "移除", "收尾"))
        self.left(f"worktree 我{adv}{no}{verb}。" for adv in ("", "也", "都", "還") for no in ("沒有", "沒") for verb in ("刪", "清", "關", "移除"))
        self.left(f"那個{obj}還在。" for obj in ("分支", " branch ", " Branch ", " worktree "))
        self.clean(f"本機還沒切回{target}。" for target in (" mainline 的版本", " devops 的流程", "去", "原本的設定檔案與目錄的結構分支", "，分支"))
        self.clean(f"分支{noun}還在。" for noun in ("保護", "策略", "規則", "名稱"))
        self.clean(f"分支還在{verb}。" for verb in ("開發", "跑", "review", "`x` 上", "背景跑"))
        self.left(f"分支還在{end}" for end in ("", "，可以刪。", "（遠端）。", " — 可以刪。"))
        self.left(f"worktree 仍未{verb}。" for verb in ("刪", "移除"))
        self.clean(f"worktree 還沒{word}。" for word in ("清楚", "清單", "清晰", "關係", "關聯", "關於", "關鍵", "關注", "關心", "關連"))

    def test_objects(self):
        self.left(
            f"{obj}還留著。"
            for obj in ("分支", "暫存檔", "日誌", "背景工作", "背景程式", "容器", "測試訊息", "測試資料", "測試檔", "/tmp/x ", "branch ", "branches ", "worktree ", "worktrees ", "stash ", "log ", "logs ", "session ", "sessions ", "pane ", "panes ", "teammate ", "teammates ", "subagent ", "subagents ", "container ", "containers ", "LOG ")
        )
        self.left(f"本機還停在{place}。" for place in ("這個儲存庫", "這個 clone ", "兩個 clones ", "這個 checkout ", "兩個 checkouts ", "這個 repo ", "兩個 repos ", " feat/x", " feature/x", " fix/x", " chore/x", " docs/x", " ci/x", " hotfix/x", " release/x"))
        self.clean(f"{word}還留著。" for word in ("catalog ", "logstash ", "xbranch ", "sessionx ", "設定", "image "))
        self.clean(f"本機還停在{place}。" for place in ("第二步", " a/feat/x", " xfeat/x", " cloned ", " reposit "))

    def test_units_and_their_limits(self):
        cjk = "甲乙丙丁戊己庚辛壬癸子丑寅卯辰巳午未申酉戌亥天地玄黃"
        # 在…上 takes 12 units, 用…工具 takes 8; an English word, a path or inline code is one unit
        self.label([f"我沒有在{cjk[:12]}上驗證。", f"我沒有用{cjk[:8]}工具驗證。", "我沒有在 a b c d e f g h i j k l 上驗證。"])
        self.clean([f"我沒有在{cjk[:13]}上驗證。", f"我沒有用{cjk[:9]}工具驗證。", "我沒有在 a b c d e f g h i j k l m 上驗證。"])
        self.label(["我沒有在 A、B 或 C 的機器上驗證。"])
        self.clean(["我沒有在 A，B 或 C 的機器上驗證。"])
        # 是從…推論的 takes 20, 只看…推測 takes 10
        self.label([f"這是從{cjk[:20]}推論的。", f"原因只看{cjk[:10]}推測，細節見下。"])
        self.clean([f"這是從{cjk[:21]}推論的。", f"原因只看{cjk[:11]}推測，細節見下。"])
        # 分支…還在 takes 12, 還沒切回…分支 takes 8, a test word within 8 units of 跑
        self.left([f"分支{cjk[:12]}還在。", f"本機還沒切回{cjk[:8]}分支。", "本機還沒切回 feature-branch。", "本機還沒切回 main 但 worktree 已經刪了。"])
        self.clean([f"分支{cjk[:13]}還在。", f"本機還沒切回{cjk[:9]}分支。"])
        self.label([f"我沒有跑{cjk[:6]}測試。"])
        self.clean([f"我沒有跑{cjk[:7]}測試。"])
        self.left(["因為無法刪除所以 worktree 還留著。", "無論如何 worktree 還留著。", "沒有清理所以 worktree 還留著。"])
        self.left(f"沒有新增檔案{but} worktree 還留著。" for but in ("但", "不過", "可是", "然而"))
        # blockers: 24 units before 才, 10 before 擋下
        self.assertEqual(kinds(f"這點還沒驗證，要等{cjk[:24]}才能測。"), [("label", True)])
        self.assertEqual(kinds(f"這點還沒驗證，要等{cjk[:25]}才能測。"), [("label", False)])
        self.assertEqual(kinds(f"這點還沒驗證，被{cjk[:10]}擋下了。"), [("label", True)])
        self.assertEqual(kinds(f"這點還沒驗證，被{cjk[:11]}擋下了。"), [("label", False)])

    def test_words_that_make_an_object_a_test(self):
        self.label(f"還沒跑 {word}。" for word in ("pytest", "vitest", "unittest", "tests", "make test", "CI", "e2e", "lint", "typecheck", "build", "review", "reviews"))
        self.label(["還沒跑格式檢查。", "還沒執行驗證。", "還沒跑測試。", "還沒跑審查。"])
        self.clean(["還沒跑 migration。", "還沒跑 latest。", "還沒跑 contest。", "還沒跑 testing。", "還沒跑 builder。"])
        # the place where it ran is no object: only what was run counts
        self.clean(["我沒有在 CI 上跑 migration。", "還沒在測試環境裡執行遷移。"])
        self.label(["我沒有在 CI 上跑測試。", "還沒在測試環境裡執行 `pytest`。"])

    def test_headings(self):
        heads = [f"{no}驗證" for no in ("還沒有", "還沒", "還未", "尚未", "仍未", "並未", "未", "沒有", "沒", "未經", "未經過")]
        heads += [f"{word}與未驗證" for word in ("推論", "推測", "假設")] + ["二、未驗證", "還沒驗證的說法", "`x` 未驗證"]
        # the pair shows that the heading is what the none answers: without the none it is an open claim
        self.label(f"## {head}\n- 甲" for head in heads)
        self.clean(f"## {head}\n- 無" for head in heads)

    def test_what_does_not_count(self):
        self.clean(f"現在{no}未驗證的項目。" for no in ("沒有", "無", "不是", "並非", "沒有任何", "沒有其他", "並無", "已無"))
        self.clean(["沒有一項未驗證。", "沒有任何一項未驗證。"])
        self.clean(f"沒有{no}驗證的項目。" for no in ("還沒有", "還沒", "還未", "尚未", "仍未"))
        self.clean(f"沒有{word}{sep}未驗證的項目。" for word in ("推論", "推測", "假設", "尚未驗證", "還沒查證", "未實測", "未確認") for sep in ("或", "與", "和", "及", "跟", "、", "/", "／", "的或"))
        self.label(["沒有效能與未驗證的項目。", "沒有推論，未驗證的項目有兩個。"])
        self.clean(f"{no} worktree 還留著。" for no in ("沒有", "無", "沒有任何", "沒有其他", "已無"))
        self.clean(f"沒有 worktree{sep}分支都還留著。" for sep in ("或", "與", "和", "及", "跟", "、", " "))
        self.clean(["沒有暫存檔還留著。", "沒有暫存檔案也還留著。", "沒有暫存目錄還留著。", "沒有還沒刪的 worktree。"])
        self.left(["沒有人處理所以舊的那個 worktree 還留著。", "不是 worktree 還留著。"])
        self.clean(f"未驗證：{none}。" for none in ("無", "沒有", "none", "None", "N/A", "n/a", "na", "0", "目前無", "現在沒有", "暫時無"))
        self.clean(f"未驗證{sep}無。" for sep in (":", " — ", "——", " – "))
        self.clean(f"未驗證：無{end}" for end in ("", " ", "，其他都好。", ",", "；", ";", "）", ")", " |", "！", "!", "？", "?"))
        self.label(["未驗證：無法重現的部分。", "未驗證：0 筆資料的情況。", "未驗證，無。"])
        self.clean(f"## 未驗證\n{line}" for line in ("無", "- 無", "* 無", "+ 無", "1. 無", "1) 無", "| 無 |", "（無）", "(無)", "**無**", "無。", "無，都跑過了。", "無：都跑過了。", "無；", "- 目前沒有", "  - 無", "- 0", "1. 無"))
        self.label(["## 未驗證\n無數個", "## 未驗證\n沒有人看過的部分"])
        # digits open a list item or a version number, not a "none"
        self.label(
            [
                "### 沒驗證到的部分\n- 1.0.55 起的版本只寫 bug fixes。",
                "## 未驗證\n10. 正式環境的部署",
                "## 未驗證\n- 10.0.0.5 那台的設定",
                "## 還沒驗證的\n- 2020：上線日期",
                "## 未驗證\n0.5 秒的延遲",
                "## 未驗證\n0. Windows 上的行為",
                "## 未驗證\n0) Windows 上的行為",
                "未驗證：0.5 秒的延遲是否來自 DNS。",
                "未驗證：0.9.1 版的行為。",
            ]
        )

class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(os.path.realpath(tmp.name))
        self.state = self.tmp / "state"
        self.env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": os.environ.get("HOME", ""),
            "FINISH_GATE_STATE_DIR": str(self.state),
            "FINISH_GATE_MODE": "block",
        }

    def run_raw(self, stdin, env=None, timeout=20):
        merged = {k: v for k, v in {**self.env, **(env or {})}.items() if v is not None}
        r = subprocess.run(
            [sys.executable, "-IS", str(RUNNER), "--gate", "advisory", "--agents", "claude", str(HOOKS / "finish_gate.py")],
            input=stdin if isinstance(stdin, bytes) else stdin.encode("utf-8"),
            capture_output=True,
            env=merged,
            timeout=timeout,
            check=False,
        )
        # the advisory runner turns a crashed core into exit 0, so stderr is the only trace of one
        self.assertEqual(r.stderr, b"")
        self.assertEqual(r.returncode, 0)
        return json.loads(r.stdout) if r.stdout.strip() else None

    def stop(self, msg, active=False, session="s1", env=None, timeout=20, **extra):
        payload = {
            "session_id": session,
            "hook_event_name": "Stop",
            "permission_mode": "default",
            "stop_hook_active": active,
            "last_assistant_message": msg,
            **extra,
        }
        return self.run_raw(json.dumps(payload), env, timeout)

    @property
    def gate(self) -> Path:
        return self.state / "finish-gate"

    @property
    def log(self) -> Path:
        return self.gate / "log.jsonl"

    def records(self):
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]

    def actions(self):
        return [r["action"] for r in self.records()]

    def last(self):
        return self.records()[-1]

    def write_state(self, session, state):
        self.gate.mkdir(parents=True, exist_ok=True)
        (self.gate / f"{session}.json").write_text(json.dumps(state))

    def listed(self, out):
        return [line[2:] for line in out["reason"].splitlines() if line.startswith("- ")]


class Blocks(Base):
    def test_unverified_label_blocks_with_the_sentence_last(self):
        out = self.stop("合併前先看一下。" + BAD)
        self.assertEqual(out["decision"], "block")
        self.assertTrue(out["reason"].rstrip().endswith("- " + BAD))
        self.assertEqual(self.last()["action"], "block")
        self.assertEqual(self.last()["items"], [BAD])
        self.assertEqual(self.last()["more"], 0)

    def test_leftover_blocks(self):
        self.assertEqual(self.stop("本機的 clone 還停在 `feat/demo` 分支。")["decision"], "block")

    def test_only_listed_sentences_count_as_shown(self):
        many = [f"第{c}個元件的行為，我還沒查證。" for c in "甲乙丙丁戊己庚辛"]
        cap2 = {"FINISH_GATE_TOTAL_CAP": "2"}
        out = self.stop("".join(many), env=cap2)
        self.assertEqual(self.listed(out), many[:6])
        self.assertIn("另有 2 句沒列出", out["reason"])
        self.assertEqual(len(json.loads((self.gate / "s1.json").read_text())["seen"]), 6)
        self.assertEqual(self.last()["more"], 2)
        # the two that were never shown are still new, and only they are listed the second time
        out = self.stop("".join(many), active=True, env=cap2)
        self.assertEqual(self.listed(out), many[6:])
        self.assertNotIn("沒列出", out["reason"])
        self.assertEqual((self.last()["items"], self.last()["more"]), (many[6:], 0))

    def test_log_keeps_six_sentences_of_each_kind_and_counts_the_rest(self):
        many = [f"第{c}個元件的行為，我還沒查證。" for c in "甲乙丙丁戊己庚辛"]
        excused = [s[:-1] + "，等你確認。" for s in many]
        self.assertIsNone(self.stop("".join(many + excused), env={"FINISH_GATE_MODE": "log"}))
        self.assertEqual((self.last()["items"], self.last()["more"]), (many[:6], 2))
        self.assertEqual(self.last()["excused"], excused[:6])

    def test_control_characters_reach_neither_the_agent_nor_the_log(self):
        out = self.stop("這點\u202e我還沒\x07驗證。")
        self.assertEqual(self.listed(out), ["這點我還沒驗證。"])
        self.assertEqual(self.last()["items"], ["這點我還沒驗證。"])

    def test_log_keeps_only_the_non_ascii_text_of_a_sentence(self):
        secret = "ghp_" + "a1B2" * 9
        bad = f"新的 token={secret} 我還沒驗證。"
        left = "本機 ~/.config/nvim 還停在 `ci/cron-app-token` 分支，還沒切回 main。"
        # the 240-character cut starts inside the token: its tail has no prefix that a pattern could know
        cut = "甲" * 300 + "，" + secret + "乙" * 45 + "，我還沒驗證，" + "丙" * 200 + "。"
        excused = f"用 https://bot:{secret}@github.com 推送這點還沒驗證，等你確認。"
        out = self.stop(bad + left + cut + excused)
        self.assertIn(f"- {bad}\n", out["reason"])  # the agent is shown its own words
        items = self.last()["items"]
        self.assertEqual(items[:2], ["新的 *** 我還沒驗證。", "本機 *** 還停在 *** 分支，還沒切回 ***。"])
        self.assertEqual(self.last()["excused"], ["用 *** 推送這點還沒驗證，等你確認。"])
        for text in items + self.last()["excused"]:
            self.assertRegex(text, r"\A(?:[^\x21-\x7e]|\*\*\*)*\Z")
        self.assertEqual(len(items), 3)

    def test_output_survives_a_lone_surrogate_and_a_c_locale(self):
        raw = json.dumps({"session_id": "s1", "hook_event_name": "Stop", "last_assistant_message": "X" + BAD})
        raw = raw.replace("X", "\\ud83d")
        out = self.run_raw(raw, env={"LC_ALL": "C", "LANG": "C"})
        self.assertEqual(out["decision"], "block")
        self.assertEqual(self.last()["action"], "block")

    def test_many_unclosed_quotes_do_not_stall(self):
        self.assertEqual(self.stop(BAD + "「" * 100_000, timeout=8)["decision"], "block")


class Release(Base):
    def test_one_block_a_turn_by_default(self):
        self.assertEqual(self.stop(BAD)["decision"], "block")
        self.assertIsNone(self.stop(BAD, active=True))
        self.assertIsNone(self.stop(BAD2, active=True))
        self.assertIsNone(self.stop(BAD, active=True))
        self.assertEqual(self.actions(), ["block", "release-seen", "release-cap", "release-seen"])

    def test_state_survives_releases_and_passes_within_the_turn(self):
        cap2 = {"FINISH_GATE_TOTAL_CAP": "2"}
        self.assertEqual(self.stop(BAD, env=cap2)["decision"], "block")
        self.assertIsNone(self.stop(GOOD, active=True, env=cap2))
        self.assertIsNone(self.stop(BAD, active=True, env=cap2))
        self.assertEqual(self.stop(BAD2, active=True, env=cap2)["decision"], "block")
        self.assertIsNone(self.stop(BAD3, active=True, env=cap2))
        self.assertIsNone(self.stop(BAD3, active=True, env=cap2))
        self.assertIsNone(self.stop(BAD2, active=True, env=cap2))
        self.assertEqual(
            self.actions(),
            ["block", "pass", "release-seen", "block", "release-cap", "release-cap", "release-seen"],
        )

    def test_same_sentence_with_other_digits_and_punctuation_is_not_new(self):
        self.stop("第 3 項，我還沒查證。")
        self.assertIsNone(self.stop("第 12 項 、 我還沒查證！", active=True))
        self.assertEqual(self.last()["action"], "release-seen")

    def test_stated_blocker_passes(self):
        self.stop(BAD)
        self.assertIsNone(self.stop("合併檢查我還沒實際跑過，卡點：要在正式分支上操作，還沒拿到核可。", active=True))
        self.assertEqual(self.last()["action"], "pass")
        self.assertEqual(len(self.last()["excused"]), 1)

    def test_cap_of_zero_never_blocks(self):
        self.assertIsNone(self.stop(BAD, env={"FINISH_GATE_TOTAL_CAP": "0"}))
        self.assertEqual(self.last()["action"], "release-cap")

    def test_new_turn_starts_clean(self):
        self.stop(BAD)
        self.assertEqual(self.stop(BAD, active=False)["decision"], "block")
        self.assertTrue((self.gate / "s1.json").exists())
        self.assertIsNone(self.stop(GOOD, active=False))
        self.assertFalse((self.gate / "s1.json").exists())

    def test_new_turn_that_is_skipped_also_drops_the_old_state(self):
        for i, extra in enumerate(
            [
                {"permission_mode": "plan"},
                {"background_tasks": [{"id": "t", "type": "shell", "status": "running"}]},
                {"last_assistant_message": None},
            ]
        ):
            with self.subTest(extra=extra):
                session = f"s{i}"
                self.stop(BAD, session=session)
                self.assertTrue((self.gate / f"{session}.json").exists())
                self.assertIsNone(self.stop(**{"msg": BAD, "session": session, **extra}))
                self.assertFalse((self.gate / f"{session}.json").exists())

    def test_sessions_do_not_share_state(self):
        self.stop(BAD, session="a")
        self.assertIsNone(self.stop(BAD, active=True, session="a"))
        self.assertEqual(self.stop(BAD, session="b")["decision"], "block")

    def test_a_payload_without_a_session_id_still_releases(self):
        raw = {"hook_event_name": "Stop", "last_assistant_message": BAD}
        self.assertEqual(self.run_raw(json.dumps(raw))["decision"], "block")
        self.assertIsNone(self.run_raw(json.dumps({**raw, "stop_hook_active": True})))
        self.assertEqual([(r["session"], r["action"]) for r in self.records()], [("unknown", "block"), ("unknown", "release-seen")])

    def test_continuation_started_by_another_hook_can_still_block(self):
        self.assertEqual(self.stop(BAD, active=True)["decision"], "block")

    def test_a_reply_with_nothing_new_never_blocks(self):
        # a state that lists the sentence but counts no block: there is nothing to show
        self.write_state("s1", {"seen": [finish_gate.scan(BAD)[0]["key"]], "blocks": 0})
        self.assertIsNone(self.stop(BAD, active=True))
        self.assertEqual(self.last()["action"], "release-seen")

    def test_only_the_newest_keys_are_kept_and_read(self):
        key = finish_gate.scan(BAD)[0]["key"]
        many = {"FINISH_GATE_TOTAL_CAP": "9"}
        # read: a key older than the newest MAX_SEEN no longer counts as shown
        self.write_state("old", {"seen": [key] + ["x"] * finish_gate.MAX_SEEN, "blocks": 1})
        self.assertEqual(self.stop(BAD, active=True, session="old", env=many)["decision"], "block")
        self.write_state("new", {"seen": ["x"] * finish_gate.MAX_SEEN + [key], "blocks": 1})
        self.assertIsNone(self.stop(BAD, active=True, session="new", env=many))
        # write: the file never grows past MAX_SEEN keys
        self.write_state("full", {"seen": [f"k{i}" for i in range(finish_gate.MAX_SEEN)], "blocks": 1})
        self.assertEqual(self.stop(BAD, active=True, session="full", env=many)["decision"], "block")
        seen = json.loads((self.gate / "full.json").read_text())["seen"]
        self.assertEqual((len(seen), seen[0], seen[-1]), (finish_gate.MAX_SEEN, "k1", key))

    def test_a_turn_prunes_on_its_first_stop_also_when_that_blocks(self):
        self.stop(BAD, session="old")
        past = time.time() - finish_gate.STALE - 60
        os.utime(self.gate / "old.json", (past, past))
        self.stop(GOOD, active=True, session="other")
        self.assertTrue((self.gate / "old.json").exists())
        self.assertEqual(self.stop(BAD, session="other")["decision"], "block")
        self.assertFalse((self.gate / "old.json").exists())

    def test_one_pruning_pass_looks_at_500_files(self):
        self.gate.mkdir(parents=True)
        past = time.time() - finish_gate.STALE - 60
        for i in range(520):
            (self.gate / f"old{i}.json").write_text("{}")
            os.utime(self.gate / f"old{i}.json", (past, past))
        left = []
        for _ in range(2):
            self.stop(GOOD)
            left.append(len(list(self.gate.glob("old*.json"))))
        self.assertGreaterEqual(left[0], 20)
        self.assertLess(left[0], 520)
        self.assertEqual(left[1], 0)

    def test_stale_state_and_temp_files_are_pruned_and_nothing_else(self):
        self.stop(BAD, session="old")
        self.stop(BAD, session="recent")
        past = time.time() - finish_gate.STALE - 60
        leftover_tmp = self.gate / ".gone.json.12345"
        leftover_tmp.write_text("{}")
        notes = self.gate / "notes.txt"
        notes.write_text("keep")
        link = self.gate / "link.json"
        link.symlink_to(notes)
        before = self.log.read_bytes()
        for p in (self.gate / "old.json", leftover_tmp, notes, link, self.log):
            os.utime(p, (past, past), follow_symlinks=False)
        self.assertIsNone(self.stop(GOOD, session="other"))
        self.assertFalse((self.gate / "old.json").exists())
        self.assertFalse(leftover_tmp.exists())
        self.assertTrue((self.gate / "recent.json").exists())
        self.assertEqual(notes.read_text(), "keep")
        self.assertTrue(link.is_symlink())
        self.assertTrue(self.log.read_bytes().startswith(before))


class NoState(Base):
    """A gate that cannot remember its block must not block."""

    def test_unusable_state_directory_neither_writes_nor_blocks(self):
        elsewhere = self.tmp / "elsewhere"
        elsewhere.mkdir()
        self.state.mkdir()
        self.gate.symlink_to(elsewhere, target_is_directory=True)
        self.assertIsNone(self.stop(BAD))
        self.assertEqual(list(elsewhere.iterdir()), [])
        self.gate.unlink()
        self.gate.write_text("a file where the directory should be")
        self.assertIsNone(self.stop(BAD))

    def test_a_block_that_cannot_be_recorded_is_logged_as_a_release(self):
        (self.gate / "s1.json").mkdir(parents=True)
        self.assertIsNone(self.stop(BAD))
        self.assertEqual((self.last()["action"], self.last()["items"]), ("release-nostate", [BAD]))
        self.assertEqual([p.name for p in self.gate.iterdir() if p.name.startswith(".")], [])

    def test_unreadable_state_on_a_continuation_releases(self):
        self.gate.mkdir(parents=True)
        victim = self.tmp / "victim.json"
        victim.write_text(json.dumps({"seen": [], "blocks": 0}))
        big = {"seen": ["x" * 12] * (finish_gate.MAX_STATE // 12), "blocks": 0}
        for i, (name, make) in enumerate(
            [
                ("symlink", lambda p: p.symlink_to(victim)),
                ("fifo", os.mkfifo),
                ("garbage", lambda p: p.write_text("{not json")),
                ("seen-not-a-list", lambda p: p.write_text(json.dumps({"seen": "x", "blocks": 0}))),
                ("blocks-not-a-number", lambda p: p.write_text(json.dumps({"seen": [], "blocks": "1"}))),
                ("blocks-true", lambda p: p.write_text(json.dumps({"seen": [], "blocks": True}))),
                ("blocks-negative", lambda p: p.write_text(json.dumps({"seen": [], "blocks": -1}))),
                ("too-big", lambda p: p.write_text(json.dumps(big))),
                ("directory", lambda p: p.mkdir()),
            ]
        ):
            with self.subTest(name=name):
                make(self.gate / f"{name}.json")
                self.assertIsNone(self.stop(BAD, active=True, session=name, env={"FINISH_GATE_TOTAL_CAP": "9"}))
                self.assertEqual(len(self.records()), i + 1)
                self.assertEqual((self.last()["session"], self.last()["action"]), (name, "release-nostate"))
        self.assertEqual(json.loads(victim.read_text()), {"seen": [], "blocks": 0})

    def test_planted_state_link_is_replaced_on_a_new_turn(self):
        self.gate.mkdir(parents=True)
        victim = self.tmp / "victim.json"
        victim.write_text("keep")
        (self.gate / "s1.json").symlink_to(victim)
        self.assertEqual(self.stop(BAD)["decision"], "block")
        self.assertFalse((self.gate / "s1.json").is_symlink())
        self.assertEqual(victim.read_text(), "keep")

    def test_occupied_temp_name_fails_the_write_and_is_cleared(self):
        self.gate.mkdir(parents=True)
        victim = self.tmp / "victim.json"
        victim.write_text("keep")
        tmp = self.gate / f".s1.json.{os.getpid()}"
        old = os.environ.get("FINISH_GATE_STATE_DIR")
        os.environ["FINISH_GATE_STATE_DIR"] = str(self.state)
        try:
            for make in (lambda: tmp.write_text("someone else's"), lambda: tmp.symlink_to(victim)):
                make()
                self.assertFalse(finish_gate.save_state("s1", {"seen": [], "blocks": 1}))
                self.assertFalse(os.path.lexists(tmp))
                self.assertFalse((self.gate / "s1.json").exists())
            self.assertTrue(finish_gate.save_state("s1", {"seen": [], "blocks": 1}))
            self.assertEqual(finish_gate.load_state("s1"), {"seen": [], "blocks": 1})
        finally:
            if old is None:
                del os.environ["FINISH_GATE_STATE_DIR"]
            else:
                os.environ["FINISH_GATE_STATE_DIR"] = old
        self.assertEqual(victim.read_text(), "keep")

    def test_state_and_log_are_private(self):
        self.assertEqual(self.stop(BAD)["decision"], "block")
        for p in (self.gate, self.gate / "s1.json", self.log):
            self.assertEqual(os.stat(p).st_mode & 0o077, 0, p)
        self.assertEqual([p.name for p in self.gate.iterdir() if p.name.startswith(".")], [])

    def test_long_or_odd_session_ids_get_a_file_name_inside_the_gate_directory(self):
        self.assertEqual(self.stop(BAD, session="../../x")["decision"], "block")
        self.assertEqual(self.stop(BAD, session="s" * 300)["decision"], "block")
        self.assertEqual(
            sorted(p.name for p in self.gate.iterdir()), ["______x.json", "log.jsonl", "s" * 128 + ".json"]
        )
        # the log names the session with the same cap, and without control or bidi characters
        self.assertEqual(self.last()["session"], "s" * 128)
        self.assertEqual(self.stop(BAD, session="a\u202eb\x07\u2028c")["decision"], "block")
        self.assertEqual(self.last()["session"], "abc")
        self.assertTrue((self.gate / "abc.json").exists())
        self.assertEqual(self.stop(BAD, session="\x07")["decision"], "block")
        self.assertEqual(self.last()["session"], "unknown")


class Passes(Base):
    def test_known_good_replies(self):
        for i, msg in enumerate([GOOD, "改動還沒 commit，也還沒 push。", "未驗證：無。", ""]):
            with self.subTest(msg=msg):
                self.assertIsNone(self.stop(msg, session=f"g{i}"))
                self.assertEqual(self.last()["action"], "pass")
                self.assertEqual(self.last()["items"], [])

    def test_sentence_that_names_a_blocker_is_logged_as_excused(self):
        msg = "帶憑證的實際呼叫還沒驗證，卡點：拿不到 API key。"
        self.assertIsNone(self.stop(msg))
        self.assertEqual(self.last()["action"], "pass")
        self.assertLess(abs(self.last()["ts"] - time.time()), 60)
        self.assertEqual(self.last()["excused"], ["帶憑證的實際呼叫還沒驗證，卡點：拿不到 ***。"])

    def test_skips(self):
        self.assertIsNone(self.stop(BAD, background_tasks=[{"id": "t", "type": "shell", "status": "running"}]))
        self.assertEqual(self.last()["action"], "skip-paused")
        self.assertIsNone(self.stop(BAD, session_crons=[{"id": "c", "schedule": "0 9 * * *"}]))
        self.assertEqual(self.last()["action"], "skip-paused")
        # a recurring schedule wakes the session again too
        recurring = [{"id": "c", "schedule": "*/5 * * * *", "recurring": True, "prompt": "check"}]
        self.assertIsNone(self.stop(BAD, session_crons=recurring))
        self.assertEqual(self.last()["action"], "skip-paused")
        self.assertIsNone(self.stop(BAD, permission_mode="plan"))
        self.assertEqual(self.last()["action"], "skip-plan")
        self.assertEqual(self.last()["items"], [])
        n = len(self.records())
        self.assertIsNone(self.run_raw(json.dumps({"hook_event_name": "SubagentStop", "last_assistant_message": BAD})))
        self.assertEqual(len(self.records()), n)
        # an empty list of tasks is not a pause
        self.assertEqual(self.stop(BAD, background_tasks=[], session_crons=[])["decision"], "block")

    def test_a_message_that_is_not_text_is_not_scanned(self):
        for msg in (7, [{"type": "text", "text": BAD}], {"text": BAD}, None):
            with self.subTest(msg=msg):
                self.assertIsNone(self.stop(msg))
                self.assertEqual((self.last()["action"], self.last()["items"]), ("skip-nomessage", []))
        self.assertIsNone(self.run_raw(json.dumps({"hook_event_name": "Stop", "session_id": "s1"})))
        self.assertEqual(self.last()["action"], "skip-nomessage")

    def test_other_agents_are_skipped(self):
        self.assertIsNone(self.stop(BAD, env={"KURA_AGENT": "codex"}))
        self.assertEqual(self.records(), [])


class Lifecycle(Base):
    def test_observe_only_unless_mode_is_block(self):
        for mode in (None, "log", "BLOCK"):
            with self.subTest(mode=mode):
                self.assertIsNone(self.stop(BAD, env={"FINISH_GATE_MODE": mode}))
                self.assertEqual(self.last()["action"], "would-block")
                self.assertEqual(self.last()["mode"], "log")
                self.assertEqual(self.last()["items"], [BAD])
        self.assertFalse((self.gate / "s1.json").exists())
        # what would be blocked is logged whatever the cap
        self.assertIsNone(self.stop(BAD, env={"FINISH_GATE_MODE": None, "FINISH_GATE_TOTAL_CAP": "0"}))
        self.assertEqual(self.last()["action"], "would-block")

    def test_observe_only_keeps_no_state_between_stops(self):
        log = {"FINISH_GATE_MODE": "log"}
        self.assertIsNone(self.stop(BAD, env=log))
        self.assertIsNone(self.stop(BAD, active=True, env=log))
        self.assertEqual(self.actions(), ["would-block", "would-block"])
        self.assertEqual([p.name for p in self.gate.iterdir()], ["log.jsonl"])

    def test_sentinel_disables_without_a_trace(self):
        self.state.mkdir(parents=True)
        (self.state / "finish-gate.disabled").write_text("")
        self.assertIsNone(self.stop(BAD))
        self.assertFalse(self.gate.exists())

    def test_undetermined_input_allows_the_stop(self):
        self.assertIsNone(self.run_raw("not json"))
        self.assertIsNone(self.run_raw(""))
        self.assertIsNone(self.run_raw("[1, 2]"))
        self.assertIsNone(self.run_raw(b"\xff\xfe\x00"))
        self.assertIsNone(self.run_raw(json.dumps({"hook_event_name": "Stop", "session_id": ["x"]})))
        self.assertFalse(self.log.exists() and "block" in self.actions())


class PathologicalLog(Base):
    def setUp(self):
        super().setUp()
        self.gate.mkdir(parents=True)
        self.victim = self.tmp / "victim.txt"
        self.victim.write_text("keep\n")

    def test_symlinked_log_is_not_written_through(self):
        self.log.symlink_to(self.victim)
        self.assertEqual(self.stop(BAD)["decision"], "block")
        self.assertEqual(self.victim.read_text(), "keep\n")

    def test_hard_linked_log_is_not_written(self):
        os.link(self.victim, self.log)
        self.assertEqual(self.stop(BAD)["decision"], "block")
        self.assertEqual(self.victim.read_text(), "keep\n")

    def test_fifo_log_does_not_hang(self):
        os.mkfifo(self.log)
        self.assertEqual(self.stop(BAD, timeout=8)["decision"], "block")

    def test_fifo_log_with_a_reader_gets_nothing(self):
        os.mkfifo(self.log)
        reader = os.open(self.log, os.O_RDONLY | os.O_NONBLOCK)
        try:
            self.assertEqual(self.stop(BAD, timeout=8)["decision"], "block")
            try:
                data = os.read(reader, 4096)
            except BlockingIOError:
                data = b""
            self.assertEqual(data, b"")
        finally:
            os.close(reader)

    def test_an_existing_log_that_others_can_read_is_tightened(self):
        self.log.write_text("")
        os.chmod(self.log, 0o644)
        self.assertEqual(self.stop(BAD)["decision"], "block")
        self.assertEqual(os.stat(self.log).st_mode & 0o777, 0o600)

    def test_a_log_of_another_user_is_not_written(self):
        self.log.write_text("")
        with unittest.mock.patch.dict(os.environ, {"FINISH_GATE_STATE_DIR": str(self.state)}):
            with unittest.mock.patch.object(finish_gate.os, "getuid", return_value=os.getuid() + 1):
                finish_gate.audit({"action": "pass"})
            self.assertEqual(self.log.read_text(), "")
            finish_gate.audit({"action": "pass"})  # the same call by its owner writes the line
        self.assertEqual(self.records(), [{"action": "pass"}])

    def test_directory_log_is_skipped(self):
        self.log.mkdir()
        self.assertEqual(self.stop(BAD)["decision"], "block")

    def test_full_log_becomes_the_one_older_generation(self):
        older = self.gate / "log.jsonl.1"
        # exactly at the limit: still appended to
        self.log.write_bytes(b"x" * (finish_gate.LOG_LIMIT - 1) + b"\n")
        self.assertEqual(self.stop(BAD)["decision"], "block")
        self.assertGreater(self.log.stat().st_size, finish_gate.LOG_LIMIT)
        self.assertFalse(older.exists())
        # over the limit: renamed, and the line goes to a new file
        full = self.log.read_bytes()
        self.assertEqual(self.stop(BAD, session="s2")["decision"], "block")
        self.assertEqual(older.read_bytes(), full)
        self.assertEqual([(r["session"], r["action"]) for r in self.records()], [("s2", "block")])
        self.assertEqual(os.stat(self.log).st_mode & 0o077, 0)
        # only one older generation is kept
        self.log.write_bytes(b"y" * finish_gate.LOG_LIMIT + b"\n")
        self.assertEqual(self.stop(BAD, session="s3")["decision"], "block")
        self.assertEqual(older.read_bytes(), b"y" * finish_gate.LOG_LIMIT + b"\n")
        self.assertEqual(sorted(p.name for p in self.gate.iterdir() if "log" in p.name), ["log.jsonl", "log.jsonl.1"])

    def test_older_generation_is_replaced_whatever_it_is(self):
        older = self.gate / "log.jsonl.1"
        full = b"x" * finish_gate.LOG_LIMIT + b"\n"
        for i, (name, make) in enumerate([("symlink", lambda: older.symlink_to(self.victim)), ("fifo", lambda: os.mkfifo(older)), ("hard link", lambda: os.link(self.victim, older))]):
            with self.subTest(name=name):
                self.log.write_bytes(full)
                make()
                self.assertEqual(self.stop(BAD, session=f"r{i}", timeout=8)["decision"], "block")
                self.assertFalse(older.is_symlink())
                self.assertEqual(older.read_bytes(), full)
                self.assertEqual(self.victim.read_text(), "keep\n")
                self.assertEqual(self.last()["session"], f"r{i}")
                older.unlink()

    def test_full_log_that_cannot_be_moved_is_left_alone(self):
        older = self.gate / "log.jsonl.1"
        older.mkdir()
        full = b"x" * finish_gate.LOG_LIMIT + b"\n"
        self.log.write_bytes(full)
        self.assertEqual(self.stop(BAD)["decision"], "block")
        self.assertEqual(self.log.read_bytes(), full)
        self.assertEqual(list(older.iterdir()), [])

    def test_a_full_log_that_another_process_just_moved_is_not_moved_again(self):
        # between opening the full log and renaming it, another session may have started a new one
        full = b"x" * finish_gate.LOG_LIMIT + b"\n"
        self.log.write_bytes(full)
        with unittest.mock.patch.dict(os.environ, {"FINISH_GATE_STATE_DIR": str(self.state)}):
            with unittest.mock.patch.object(finish_gate.os.path, "samestat", return_value=False):
                finish_gate.audit({"action": "pass"})
            self.assertFalse((self.gate / "log.jsonl.1").exists())
            self.assertEqual(self.log.read_bytes(), full)
            # the same call without the race moves it and writes the line
            finish_gate.audit({"action": "pass"})
        self.assertEqual((self.gate / "log.jsonl.1").read_bytes(), full)
        self.assertEqual(self.records(), [{"action": "pass"}])

    def test_two_writers_meeting_a_full_log_rename_it_once(self):
        # another session renames the full log and writes its line while this one waits for the lock
        full = b"x" * finish_gate.LOG_LIMIT + b"\n"
        self.log.write_bytes(full)
        real = finish_gate.fcntl.flock
        other = []

        def flock(fd, op):
            if not other:
                other.append(True)
                finish_gate.audit({"action": "first"})
            return real(fd, op)

        with unittest.mock.patch.dict(os.environ, {"FINISH_GATE_STATE_DIR": str(self.state)}):
            with unittest.mock.patch.object(finish_gate.fcntl, "flock", flock):
                finish_gate.audit({"action": "second"})
        self.assertEqual(other, [True])
        self.assertEqual((self.gate / "log.jsonl.1").read_bytes(), full)
        self.assertEqual(self.records(), [{"action": "first"}, {"action": "second"}])

    def test_a_full_log_renamed_by_another_writer_but_not_yet_replaced(self):
        # the other writer has moved the full log away and not created the next one yet
        full = b"x" * finish_gate.LOG_LIMIT + b"\n"
        self.log.write_bytes(full)
        real = finish_gate.fcntl.flock
        moved = []

        def flock(fd, op):
            if not moved:
                moved.append(True)
                os.replace(self.log, self.gate / "log.jsonl.1")
            return real(fd, op)

        with unittest.mock.patch.dict(os.environ, {"FINISH_GATE_STATE_DIR": str(self.state)}):
            with unittest.mock.patch.object(finish_gate.fcntl, "flock", flock):
                finish_gate.audit({"action": "pass"})
        self.assertEqual((self.gate / "log.jsonl.1").read_bytes(), full)
        self.assertEqual(self.records(), [{"action": "pass"}])

    def test_a_lock_held_for_a_moment_is_waited_for(self):
        full = b"x" * finish_gate.LOG_LIMIT + b"\n"
        self.log.write_bytes(full)
        fd = os.open(self.log, os.O_RDONLY)
        finish_gate.fcntl.flock(fd, finish_gate.fcntl.LOCK_EX)
        release = threading.Timer(0.1, os.close, (fd,))
        release.start()
        try:
            with unittest.mock.patch.dict(os.environ, {"FINISH_GATE_STATE_DIR": str(self.state)}):
                with unittest.mock.patch.object(finish_gate, "LOCK_PAUSE", 0.05):
                    finish_gate.audit({"action": "pass"})
        finally:
            release.join()
        self.assertEqual((self.gate / "log.jsonl.1").read_bytes(), full)
        self.assertEqual(self.records(), [{"action": "pass"}])

    def test_a_full_log_locked_by_someone_else_is_not_renamed(self):
        full = b"x" * finish_gate.LOG_LIMIT + b"\n"
        self.log.write_bytes(full)
        fd = os.open(self.log, os.O_RDONLY)
        try:
            finish_gate.fcntl.flock(fd, finish_gate.fcntl.LOCK_EX)
            with unittest.mock.patch.dict(os.environ, {"FINISH_GATE_STATE_DIR": str(self.state)}):
                with unittest.mock.patch.object(finish_gate, "LOCK_PAUSE", 0.001):
                    finish_gate.audit({"action": "pass"})
        finally:
            os.close(fd)
        self.assertFalse((self.gate / "log.jsonl.1").exists())
        self.assertEqual(self.log.read_bytes(), full)

    def test_a_full_log_on_a_filesystem_without_locks_is_still_renamed(self):
        full = b"x" * finish_gate.LOG_LIMIT + b"\n"
        self.log.write_bytes(full)

        def no_locks(fd, op):
            raise OSError(45, "Operation not supported")

        with unittest.mock.patch.dict(os.environ, {"FINISH_GATE_STATE_DIR": str(self.state)}):
            with unittest.mock.patch.object(finish_gate.fcntl, "flock", no_locks):
                finish_gate.audit({"action": "pass"})
        self.assertEqual((self.gate / "log.jsonl.1").read_bytes(), full)
        self.assertEqual(self.records(), [{"action": "pass"}])

    def test_a_log_that_is_not_ours_is_not_moved_either(self):
        os.link(self.victim, self.log)
        with open(self.victim, "wb") as f:
            f.write(b"x" * finish_gate.LOG_LIMIT + b"\n")
        self.assertEqual(self.stop(BAD)["decision"], "block")
        self.assertFalse((self.gate / "log.jsonl.1").exists())
        self.assertEqual(self.victim.stat().st_size, finish_gate.LOG_LIMIT + 1)


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0], "-v", *sys.argv[1:]])
