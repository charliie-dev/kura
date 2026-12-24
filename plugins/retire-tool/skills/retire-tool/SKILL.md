---
name: retire-tool
description: "Remove or replace a tool completely: inventory every place it lives (binary, MCP server entries, skills, agent settings, declarative config, data directories, background services, credentials, notes and memories), remove them in a safe order, then sweep for leftovers on each machine. Use when the user retires, uninstalls or replaces a CLI, app, MCP server or agent tool, or asks to clean up after one; 移除工具、換掉某個工具、把舊的清乾淨. Do not use for removing a dependency from a project (use its package manager), for turning a plugin off temporarily, or for deleting a single file."
argument-hint: "The tool to retire, and what replaces it if anything"
---

# 移除或汰換工具

工具裝的時候分散在很多地方，移除時最常漏掉的是資料目錄、MCP 註冊和背景服務。照下面的順序做：先盤點、再動手、最後掃一遍。

## 1. 盤點它在哪裡

逐類查，查到的列成一張表（位置、內容、是否由宣告式設定管理）。查不到的類別也寫「沒有」，不要略過。

| 類別 | 去哪裡找 |
|---|---|
| 執行檔與套件 | `command -v <tool>`；mise、Homebrew、nix／home-manager、npm 或 uv 的全域安裝 |
| MCP server | 每個 agent 的 MCP 清單與範圍，例如 `claude mcp list`、`claude mcp get <name>`；其他 agent 的設定檔。清單只列目前目錄看得到的範圍，在別的專案目錄用 local 範圍註冊的 server 不會出現，所以也直接搜設定檔：Claude Code 的 user 與 local 註冊在 `~/.claude.json`（設了 `CLAUDE_CONFIG_DIR` 時在該目錄內），project 範圍在各專案的 `.mcp.json` |
| skill、plugin、agent 定義 | 各 agent 的 skills 目錄、plugin 清單、由套件管理器安裝的 skill |
| agent 設定 | settings 檔裡提到它的 permissions、hooks、sandbox 允許清單、環境變數 |
| 宣告式設定 | home-manager 或 dotfiles repo 裡的模組、套件清單、shell alias 與 function |
| 資料與狀態 | `~/.<tool>`、`~/.config/<tool>`、`~/.local/share`、`~/.local/state`、`~/.cache`、`~/Library/Application Support`、`~/Library/Caches` |
| 背景服務與排程 | launchd agent、systemd unit、cron、雲端排程 |
| 憑證與登入 | keychain 項目、token 檔、該服務後台的「已登入裝置」 |
| 文件與記憶 | CLAUDE.md、AGENTS.md、記憶檔、README 裡教人用它的段落 |
| 其他機器 | 使用者有第二台機器時，同一張表在那台再查一次 |

## 2. 給使用者看計畫

把表和打算怎麼處理一起給使用者。有替代工具時，計畫的第一項是確認替代工具已經接上舊工具的每個入口（MCP、skill、設定、排程）；還沒接上就先接，或先問使用者，不要等舊的拆掉才發現。

下列項目要等使用者點頭：

- 資料目錄與狀態：可能有未加密的資料或使用者還要的東西。
- 憑證與登入：撤銷 token、登出裝置由使用者自己做，你提供確切步驟。
- 雲端排程與其他刪了就拿不回來的遠端設定。
- 宣告式設定以外、你不確定是誰建立的檔案。

設定檔的修改、MCP 與 skill 的註銷、套件移除、停掉本機的背景服務與本機排程屬於可還原的步驟，使用者已經說要移除這個工具時直接做。

## 3. 依序移除

順序是為了不留下指向已不存在東西的設定：

1. 停掉正在跑的程序與背景服務，並取消它的排程（雲端排程照第 2 節等使用者點頭）。
2. 要靠工具本身才能做的登出或撤銷，先把指令交給使用者做完再往下：工具自己的 logout 指令，以及遠端 MCP server 的 `claude mcp logout <name>`。`claude mcp remove` 只刪本機存的 token，不會向授權伺服器撤銷；工具移除後它的 logout 指令也不在了。
3. 註銷 MCP server、skill、plugin；拿掉 agent 設定裡提到它的規則。local 範圍的 MCP 註冊要在註冊它的那個專案目錄裡執行 `claude mcp remove <name> -s local`（`.claude.json` 的 `projects` 底下，key 就是那個目錄）；在別的目錄執行會回報找不到。那個目錄已經不存在時交給使用者決定，不直接改 `.claude.json`。
4. 從宣告式設定移除（模組、套件、alias、環境變數），照該 repo 的 commit 流程提交，再套用設定（例如 `home-manager switch`）。由宣告式設定管理的東西只改來源，不手動刪產物；套用要由使用者執行時把指令交給使用者，等套用完再做後面的驗證。
5. 移除不是由宣告式設定管理的套件與執行檔。
6. 資料與狀態目錄移到垃圾桶，不用 `rm`；逐一寫出字面路徑。用系統的垃圾桶指令（macOS 是 `trash <路徑>`）；機器上沒有垃圾桶指令時，`mv` 到一個帶日期的暫存目錄並回報路徑。
7. 其餘的憑證（keychain 項目、token 檔、服務後台的已登入裝置）：把要執行的指令或要點的頁面交給使用者。
8. 刪掉文件裡教人用舊工具的段落。

## 4. 掃一遍殘留

```sh
rg -i --hidden --no-ignore -L -l -g '!.git' '<tool>' <宣告式設定 repo> <各 agent 的設定目錄> <設定目錄外的設定檔>
```

設定目錄外的設定檔指放在家目錄的那些，例如 `~/.claude.json`。`-L` 讓它跟著 symlink 走，用 symlink 掛進設定目錄的 skill 與設定檔才掃得到；`--no-ignore` 讓被 ignore 規則排除的本機設定檔（例如 `settings.local.json`）也掃得到；`-g '!.git'` 跳過版本庫內部，那裡的命中是 commit 歷史。樣式是不分大小寫的子字串：工具名稱很短或是常見字串時加 `-w` 只比對整個字，還是太多就改搜它的設定鍵或路徑。

對話紀錄與備份裡的命中是歷史，不用處理；設定、文件、記憶裡的命中要處理或說明為什麼留著。再跑一次第 1 步的 `command -v` 與 MCP 清單，確認它們回報找不到；MCP 清單看不到別的專案的 local 範圍，那一部分以這次掃描為準。

## 5. 回報

列出：移除了什麼、移到垃圾桶的路徑、交給使用者做的憑證步驟、刻意留下的項目與原因、另一台機器是否已做。記憶裡描述這個工具用法的條目，改寫成現況或刪除。
