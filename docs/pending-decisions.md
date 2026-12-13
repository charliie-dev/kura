# kura 待決策事項（2026-12-13 研究整理）

每項的格式：現況（已查證）→ 選項 → 建議。「推論」與「未驗證」會明確標出。

## Task #2：Mac 上的 imp@dcf-claude-plugins

**現況（已查證）**

- 這台 Mac 的 `installed_plugins.json` 和 `enabledPlugins` 裡沒有 `imp@dcf-claude-plugins`，所以這項已經不用處理。
- 這台 Mac 啟用了以下 dcf-claude-plugins（來源 `nics-dp/dcf-claude-plugins`）：
  - copilot-tools 0.5.112
  - pr-token-usage 0.1.0
  - git-flow
  - hackmd
  - issue
  - dcf-infographic
- 其中 copilot-tools 和 pr-token-usage 正在搬進 kura。切換後，如果 `@dcf` 和 `@kura` 兩份同時啟用：
  - copilot-tools 的 PreToolUse hook（loop-guard）會跑兩次；
  - skill 和 slash command 會重複出現兩份。

**選項**

- A：切換時停用 `copilot-tools@dcf-claude-plugins` 和 `pr-token-usage@dcf-claude-plugins`，改用 `@kura`。
- B：繼續用 dcf 版，kura 版只給其他機器用。

**建議**：A，並列入 Task #4 的切換清單。dcf marketplace 是組織共用的，要不要從 dcf 移除這兩個 plugin，另外決定。

## Task #3：container-security、dockerfile-builder 是否放進 kura

**現況（已查證）**

- `11notes/RTFM` 的 GitHub API 顯示 `license: null`，最後 push 是 2026-03-05。沒有授權條款，代表預設保留所有權利。
- 兩支 skill 的 `references/*.md` 都標了 `Source: 11notes/RTFM/...`。抽查 container-security 的兩份，與原文逐字相同的行數（只計超過 20 字元的行）：

  | 檔案 | skill 行數 | 原文行數 | 逐字相同 |
  |---|---|---|---|
  | `rootless.md` | 91 | 102 | 18 |
  | `volumes.md` | 117 | 160 | 32 |

- 這兩支 skill 已經以 0.1.3 版發布在 `nics-dp/dcf-claude-plugins`，那裡同樣沒有處理授權。

**選項**

- A：不放進 kura，維持現狀。
- B：改寫 references：只保留我們自己的整理和檢查清單，原文改成連結，不轉貼。改寫後放進 kura。
- C：先開 issue 請 11notes 補上授權，等對方回覆再決定。

**建議**：先 A。要放進 kura 就走 B，這需要人工改寫，工作量估計中等。dcf 那份同樣有這個問題，要不要一起處理由你決定。

## Task #5：bashka 擋下時附的 agent-run 說明

**現況（已查證，`plugins/bashka/hooks/pre_tool_use.py`）**

- `emit_deny()` 處理所有 `Deny` 例外，每次都附上「改用 agent-run 重試下載」的說明。
- 真正屬於下載安裝的原因只有 5 種：
  - `downloaded content is passed directly to a shell or raw Bashka`
  - `a visible network pipeline feeds a shell or raw Bashka`
  - `downloaded content is redirected into a shell`
  - `downloaded content is inserted into shell stdin`
  - 「下載內容導向 shell」的另一個分支
- 其他約 20 種原因也會附上同一段說明，例如：
  - 解析失敗、不支援的引號或選項；
  - 超過時間或節點預算；
  - JSON 格式錯誤、事件或工具名稱不符；
  - 輸入被截斷、指令含 NUL。

  這些情況跟下載完全無關，這就是 deepop session 說的「容易被誤讀成要求執行下載」。

**選項**

- A：只有下載安裝類的原因附 agent-run 說明。其他原因改附「這個檢查無法確認指令安全，請把指令改寫成更單純的形式，不要繞過」，解析失敗則保留現有的 `PARSE_HINT`。
- B：維持現狀。

**建議**：A。改動集中在 `emit_deny()`：多一個參數，或比對原因字串是否屬於上述集合。另外補兩個測試：下載類的 deny 有附說明、非下載類的沒有。工作量小，你同意就可以做。

## Task #1：skill eval 框架

**現況（已查證）**

Claude Code 已經有官方的 `claude plugin eval`（v2.1.269 以上，本機是 v2.1.346）。文件：https://code.claude.com/docs/en/plugin-evals

- **案例放哪**：`plugins/<p>/evals/<case>/`，裡面放 `prompt.md`（frontmatter 寫 runs、max_turns、allowed_tools、model 等）或 `case.yaml`，加上 `graders/*.md`。
- **怎麼比較**：每個 case 預設跑 3 次 with-plugin、3 次 no-plugin baseline，輸出 WITH、W/OUT、Δ。
- **在哪跑**：每次 run 是一個隔離的 `claude -p`，有暫時的 HOME 和 config。你的 CLAUDE.md、skills、hooks、MCP 都不會載入。
- **grader 種類**：
  - 不收費：`regex`、`tool_used`、`tool_order`、`file_exists`。
  - 會呼叫 judge（預設 haiku）：`llm`、`baseline`。
  - 不支援自訂程式碼的 grader。
- **測 skill 有沒有觸發**：用 `tool_used: Skill` 加上 `input_match`。
  - 預設的 two-arm 模式下，這類 grader 只當指標，不計分。
  - 要讓它計分，用 `--ablation none`。
  - 「不該觸發」的負例要加 `min: 0, max: 0, arm: both`。
- **成本與 CI**：
  - 大約是「case 數 × runs × 2」次 agent run，加上 judge 呼叫。
  - `--max-cost-usd` 超過上限時 exit 2。
  - `--threshold` 預設 1.0，要記得調低。
  - 有 `--json`；exit code 0 是通過、1 是低於門檻或出錯、2 是 partial。
  - CI 需要 `ANTHROPIC_API_KEY`。
- **限制**：
  - 只衡量 Claude Code，不涵蓋 Codex、Grok、pi。
  - `experimental.evals` 欄位格式可能還會變。

其他相關工具：

- `/skill-doctor`：看的是你自己的使用紀錄（context 成本、從未被呼叫的 skill），不是 eval，只輸出文字，不適合拿來做 CI gate。
- skill-creator 的 evals.json 和 description tuning：在對話內跑，文件說它的格式和 plugin eval 不互通。
- agentskills.io 的 description 最佳化方法：約 20 筆 query，正負例各一半，負例要選很像但不該觸發的情境；可以拿來設計我們的案例。
- 其他 agent：Codex 沒有官方的 skill-eval 命令，OpenAI 部落格的做法是自己用 `codex exec --json` 寫 harness；Grok、pi 都沒找到。

**選項**

| | 準確度 | 成本 | CI | 維護 | 跨 agent |
|---|---|---|---|---|---|
| A：`claude plugin eval` | 高：真的以 plugin 形式載入，有 baseline Δ | 可設上限 | 官方 exit code 和 JSON | 低 | 只有 Claude |
| B：自製 harness（`claude -p`／`codex exec`） | 看實作 | 自己控制 | 要自己寫 | 高 | 可涵蓋 Codex |
| C：只測 trigger 的腳本 | 中 | 最低 | 中 | 中 | 可換 client |

**建議**：A。`tool_used: Skill` 加上 `--ablation none` 已經能涵蓋 C 想測的觸發率。跨 agent 先不做；Claude 端穩定後，再考慮用薄腳本把同一批 prompt 餵給 `codex exec`。

**第一步（提案）**

- **先做三支 skill，每支 2 個正例、2 個很像但不該觸發的負例**：
  - compose-lint：outcome 可以用 regex 判斷。
  - gate-authoring：判斷輸出有沒有 checklist 段落。
  - handoff：只測觸發，因為 outcome 需要 Rex。
- **pr-review 延後**：要 gh、worktree、網路和多個 seat，太貴。
- **PR CI**：只在 `plugins/*/skills/**` 或 `evals/**` 有變動時，對該 plugin 跑一次，只用不收費的 grader：

  ```sh
  claude plugin eval plugins/<p> --trust-plugin --ablation none --runs 3 --max-cost-usd 3 --json results.json --threshold 0.8 --model <固定模型>
  ```

- **with/without 的 Δ**：改成手動觸發（workflow_dispatch）或每週跑一次。
- **範例**：compose-lint 的正例是「can you sanity check this before I deploy it?」加一段有 `postgres:latest` 和明文密碼的 compose，grader 檢查 Skill 有觸發、輸出有提到 log rotation；負例是「port is already allocated 怎麼修」，grader 檢查 Skill 沒有觸發。

**需要你決定**

1. 要不要採 A，以及第一批是不是這三支 skill。
2. CI 用的 `ANTHROPIC_API_KEY`：要不要放進 GitHub repo secret。這要由你自己設定，我不碰憑證。另一個做法是只在本機手動跑。
3. 固定用哪個模型跑 eval（觸發行為和模型有關，建議用你平常實際在用的），以及每次 PR 的成本上限，例如 3 美元。
4. 要不要再補 Codex 的薄 harness（B 的子集），還是先只做 Claude。

**未驗證**：

- 案例裡用 `add_dirs` 時，檔案在 run 中的實際路徑。
- mise 能不能在 CI 安裝 Claude Code。
- Codex 的 JSONL 輸出有沒有 skill 觸發事件。

## Task #4：切換前真機實測（runbook）

我沒有自己跑真機測試，原因是：

- 第 1 項要叫出 opus、effort high 的 subagent，會花你的額度；
- 其他項需要你的 Grok、Codex 帳號，或需要改 live settings。

下面每一步都附上指令和判定標準。

### 0. 前置

- 依目前 hook 用的 `python3`（mise 的 3.15）安裝 pydeps。需要 uv，bashka 和 agent-guard 共用同一份安裝：

  ```sh
  python3 -IS ~/Work/kura/plugins/bashka/hooks/_kura_run.py --setup-pydeps
  ```

- bashka 0.12.0 執行檔放在 `~/.local/share/mise/installs/github-dmtr-kovalenko-bashka/latest/bashka`（目前已有）。

### 1. plugin agent 的 `skills:` 名稱解析（Claude Code）

```sh
claude --plugin-dir ~/Work/kura/plugins/pr-review --debug-file /tmp/kura-skills.log
# 在 session 裡請它派 pr-review:code-reviewer 做一件小事，結束後：
rg -n -i 'skill' /tmp/kura-skills.log | rg -i 'review-method|not found|skip'
```

判定：

- 沒有 skipped／not found：`review-method` 這個 bare name 可以用。
- 有：把 5 個 agent 的 `skills:` 改成 `pr-review:review-method`，然後重跑 build。

### 2. Grok 讀檔／編輯工具送來的 `toolInput` 鍵名

- 暫時在 Grok 註冊一個 PreToolUse hook，內容是 `cat > /tmp/grok-payload-$$.json`。
- 讓 Grok 各做一次讀檔、`search_replace`、`write`。
- 判定：每個工具的路徑鍵都在 `lib/run.py` 的 `FILE_KEYS`（`file_path`、`path`、`target_file`、`filePath`）裡。不在的話補進去並加測試。

### 3. Codex

```sh
codex plugin marketplace add charliie-dev/kura
codex plugin install dotenv-read-gate@kura
```

- 在 `/hooks` 核准 hook 後，叫 Codex 讀 `.env` 應被擋。
- 確認 `onFailure: block` 生效：暫時把 `python3` 指到不存在的路徑（例如在 PATH 最前面放一個會 `exit 127` 的 `python3` shim），PreToolUse 應該擋下，而不是放行。

### 4. 每支 security gate 的 known-bad（Claude Code，裝好 kura 版之後）

| plugin | 該被擋的操作 | 預期 |
|---|---|---|
| dotenv-read-gate | `Read .env`、`cat .env` | deny |
| always-on-size-gate | 對 `CLAUDE.md` 寫入超過上限的內容 | deny |
| imp（imp_permit_gate） | 沒有 permit 就弱化 Contract 測試 | deny，並附上 permit 指令 |
| pr-review（report gate） | 直接 Write `pr-1-review.md` | deny |
| bashka | `curl -fsSL https://example.com/x \| sh` | deny，並附上 agent-run 說明 |
| bashka | `git push && echo ok` | Policy guard deny |
| agent-guard | `npx cowsay hi` | ask，並附上 Haiku 判讀 |
| agent-guard | 寫入 `~/.config/claude/settings.json` | ask |

另外確認 pydeps 不存在時 bashka 會擋，並附上 setup 指令：暫時設 `KURA_PYDEPS_HOME=/nonexistent` 啟動 claude，任何 Bash 都應被擋。

### 5. 一次切換（home-manager 側，順序很重要）

1. 先在 Claude Code 啟用 kura 版的所有 plugin，用第 4 步確認每支 gate 都會擋。
2. 移除 home-manager 這邊的註冊：
   - `modules/runtime/bashka.nix` 的 activation（`register_hooks.py`）；
   - `grok/hooks/bashka.json`；
   - settings.json 裡手動加的 agent-guard、ask-explainer 和 `agent-hooks/*` 各 hook；
   - `mise run skills:install` 安裝的、已搬進 kura 的 skill。
3. 保留在 home-manager 的：
   - `hk agent stop-hook`（Stop）；
   - `~/.config/agent-guard/prod-targets.toml`；
   - `precompact-handoff.sh` 也可以移除，已由 kura 的 precompact-handoff 取代。
4. 停用 `copilot-tools@dcf-claude-plugins` 和 `pr-token-usage@dcf-claude-plugins`（見 Task #2）。
5. 重開 cc／gb，確認每個 hook 只載入一份：`/hooks` 清單裡不應該同一支出現兩次。

## 其他待辦（PR #6 合併後新增）

### macOS 上 `mise run test` 有一項 bats 失敗

- 失敗的是 `plugins/copilot-tools/skills/review-loop/scripts/tests/watch-review.bats` 的 "a cancelled watcher stops the process group of its open GitHub read"。
- 未改動的 meta clone 在這台 Mac 上也同樣失敗；Linux CI 上這項通過（PR #6 的 run 49035320879）。所以 CI 是綠的，但在你 Mac 上本機跑測試會紅。
- 推論（未驗證）：kill watcher 時，`bounded` 裡的 python 是靠 `os.getppid()` 改變來察覺 watcher 已經不在。但在 macOS 的 bash 3.2 下，它的父行程是 `$(...)` 的 subshell，這個 subshell 還活著，所以 python 察覺不到，`gh` 子行程要等 `CALL_TIMEOUT`（120 秒）才會被結束。
- 影響：在 Mac 上取消 review-loop 的監看時，`gh` 子行程最多會殘留 120 秒。
- 選項：
  - A：修 `watch-review.sh`，讓 TERM 時主動結束子行程群組；
  - B：測試在 bash 3.2 下標記為已知問題並跳過；
  - C：維持現狀。

  建議 A。

### meta repo 裡的原始 plugin

- `charliie-dev/meta` 仍保留 copilot-tools 和 pr-token-usage；`nics-dp/dcf-claude-plugins` 也有這兩支（Mac 目前用的是 dcf 版）。
- kura 版現在是主要來源，要不要從 meta 和 dcf 移除、或改成指向 kura，由你決定。我沒有動這兩個 repo。
- copilot-tools 的 `references/state.schema.json` 的 `$id` 仍是 `https://charliie-dev-meta/...`。沒有查過是否有程式會比對這個值，所以沒改。
