---
name: review-rounds
description: "Run independent review rounds on a diff before opening or merging a pull request: a fresh reviewer subagent each round, given the diff and context but not your conclusions; fix what it finds and repeat until a round finds nothing or five rounds are used. Use when the user asks for review rounds, a Fable review, 審查輪, 送審到全過, or when a standing rule requires review rounds before a PR. Do not use for GitHub Copilot's review of a PR (copilot-tools:review-loop), a multi-seat review report (pr-review), or reviewing an imp Contract (contract-review)."
argument-hint: "What to review, e.g. \"this branch against main\" or \"PR 12\"; optionally the reviewer model"
---

# Review rounds

每一輪派一位全新的審查者看 diff，你修完再送下一輪，直到某一輪完全沒有發現，或用完五輪。審查者彼此獨立：不知道前幾輪說了什麼，也不知道你自己怎麼看這份改動。

## 開始前

1. **定範圍。** 寫下 base 與 head（分支對它的 base、PR 的 base 與 head，或單一 commit）。
   - base 用這次改動要合併進去的那個分支的最新狀態：寫成 `<remote>/<分支>`，不用可能落後的本地分支。remote 是合併目標所在的那個：自己的 repo 是 `origin`，fork 的 clone 通常是 `upstream`；先 `git fetch <remote>`。base 落後時，merge-base 會退到舊的位置，別人已合併的 commit 就混進 diff。
   - head 要是目前 checkout 的 `HEAD`。範圍是 PR 時，用 `gh pr view <n> --json baseRefName,headRefName` 取 base 與 head，再 `gh pr checkout <n>`。
   - diff 從 merge-base 取：`git diff <base>...HEAD`（三個點）；commit 清單用 `git log <base>..HEAD`（兩個點）；單一 commit 用 `git show <sha>`。不要給審查者 `git diff <base>..HEAD`：base 在分支建立後有新 commit 時，它會把那些 commit 反向列成這個分支刪掉的內容。
   - 工作樹要乾淨：沒 commit 的改動審查者看不到。
2. **定審查模型。** 照使用者或專案規則指定的模型；規則寫 Fable 就用 Fable，不自行換成別的。Fable 要在 Agent 的 description 加 `<fable-ok: 理由>`。使用者沒指定、規則也沒寫時用 opus。
3. **確認本地檢查是綠的。** 先跑專案自己的測試與 lint。審查輪用來找你沒想到的問題，不是代替測試。

## 每一輪

1. **派審查者。** 用 Agent 工具開一個新的 `general-purpose` subagent（不要用上一輪的，也不要 fork），照下面的範本寫 brief。只給範圍、背景與規範來源，不給你的結論、不給前幾輪的發現。會跑測試的審查者一次只派一位。

   ```text
   You are an independent reviewer. Review a change in <absolute repo path> before it becomes a
   pull request. The diff is `git diff <remote>/<base branch>...HEAD` (three dots: from the merge
   base) and its commits are `git log <remote>/<base branch>..HEAD`. Do not modify anything in the
   repository; write only your report file.

   What the change is: <two or three sentences: what it adds or fixes, where its stated behaviour
   is written (docs, docstring, tests)>.
   Conventions: <paths of the project's CLAUDE.md, contributing notes, a comparable existing file>.
   How to check: <the exact test command for the touched area; what not to run>.

   Look for, in this order: wrong behaviour against what the change claims; crashes, hangs and
   regressions; places where code, docs and tests disagree; tests that cannot fail or stated
   behaviour with no test. No style preferences. Every finding needs evidence you produced: a
   command you ran with its output, or file and line.

   Write the report to <absolute path of a new file>: one block per finding with severity
   (MUST-FIX, SHOULD-FIX or NIT), evidence, and the smallest fix you would accept. End the file
   with the line FINDING_COUNT=<number of findings of any severity>. Reply with that line and a
   five-line summary only.
   ```

2. **讀報告，逐條查證。** 每條發現先自己重現，再決定：
   - 屬實 → 修。修 bug 時補一個沒修就會失敗的測試。
   - 不屬實 → 記下你重現的指令與結果，當作駁回的證據。不因為審查者說了就改。程式碼看起來像有問題其實沒有時，補一行說明原因的註解或一個測試，讓下一位審查者在 diff 裡看得到原因。
   - 屬實但超出這次範圍 → 專案是使用者自己的 repo 時記成那個 repo 的 issue；不是使用者自己的 repo 時不開 issue，列在最後的回報裡給使用者決定。下一輪的 brief 在「What the change is」加一句範圍說明（`<X> is out of scope here`，有 issue 時接 `, tracked in <issue>`）；這是範圍，不算把前一輪的發現交給審查者。
3. **重跑本地檢查，commit。** 一輪的修正一個 commit（或依邏輯拆開），不 amend 前面已審過的 commit。這一輪沒有任何修改就不 commit。
4. **判斷要不要再一輪。** 這一輪 `FINDING_COUNT=0` 才算過；有 NIT 也不算過。沒過就回到第 1 步，派新的審查者看更新後的範圍。

## 停止條件

- 某一輪 `FINDING_COUNT=0` → 通過，接著做開 PR 或合併的步驟。
- 用完五輪仍有發現 → 停下來回報，不自行再加輪數。
- 同一條發現在兩輪都被提出、兩次都被你駁回 → 停下來，把發現與你的證據交給使用者裁決。
- 這一輪的發現全部被駁回或延後，範圍內沒有任何修改 → 不再送同樣的內容，回報並交給使用者決定。
- 審查模型的額度用完 → 問使用者要等額度還是換模型，不自行換。
- 審查者沒有交報告就停了 → 讀它的輸出檔或 transcript 找結果；找不到才重派，並算同一輪。

## 回報

結束時告訴使用者：用了幾輪；每輪幾條發現、修了哪些、駁回哪些（附證據）；範圍外的項目（記成 issue 的，與留給使用者決定的）；最後一輪的結果。專案另有收尾規則（例如通過後還要做一輪註解或文件檢查）時照專案的做。
