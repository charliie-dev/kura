---
name: gh-notifications-triage
disable-model-invocation: true
description: "Work through the GitHub notification inbox with gh: group the threads, mark merged and closed ones done, check whether each CI failure still matters, and explain release notifications one app at a time with whether they affect the user's setup. Use when the user asks to clean up, triage or go through GitHub notifications; 清 GitHub 通知、整理通知、看一下 release 通知. Do not use for reviewing a pull request (pr-review), for handling Copilot's review comments (copilot-tools:review-loop), or for project issue boards."
---

# GitHub 通知分流

目標是把收件匣（未讀與已讀但還沒標成完成的通知）清到只剩需要使用者本人處理的東西，而且每一則被清掉的通知都有理由。全程用 `gh`，不開瀏覽器。

## 1. 取回並分組

```sh
gh api 'notifications?all=true&is_done=false&per_page=50' --paginate \
  --jq '.[] | [.id, .reason, .subject.type, .repository.full_name, .subject.title, (.subject.url // "")] | @tsv'
```

分成五組，先回報各組數量再往下做：

| 組 | 判斷方式 |
|---|---|
| 已合併的 PR、已關閉的 issue | 讀 `subject.url` 的 `state` 與 `merged` |
| 關閉但沒合併的 PR | 同上，`state=closed` 且 `merged=false` |
| CI（`CheckSuite`、workflow run） | `subject.type` |
| Release | `subject.type` |
| 需要本人處理 | 仍開著的 PR 或 issue，且 `reason` 是 `review_requested`、`mention`、`assign`；以及上面四組以外的 |

一則通知只歸一組，先看狀態再看 `reason`：PR 或 issue 已合併或已關閉，就歸前兩組，即使它的 `reason` 是 `review_requested`、`mention` 或 `assign`；`reason` 只用來判斷仍開著的那些。

使用者可能已經手動清掉一部分，取回的數量比預期少是正常的，不用追問。

## 2. 已合併、已關閉：直接標成完成

這兩組不用問，直接標成完成：

```sh
gh api -X DELETE "/notifications/threads/<id>"
```

`DELETE` 才會把通知從網頁收件匣移走；`PATCH` 只標已讀。標成完成後，單用 `all=true` 的清單仍會列出它，所以驗證時要帶 `is_done=false`。專案的規則或記憶裡若有「這類 PR 核准後不用再看」的約定，照那個約定歸到這一組。

## 3. CI 通知：先看還有沒有關係

逐則判斷，不整批清。`CheckSuite` 通知沒有 `subject.url`，標題的形狀是「`<workflow> workflow run failed for <branch> branch`」；用其中的 workflow 名稱與分支查後來的 run：

```sh
gh run list -R <owner/repo> -b <branch> -w <workflow> -L 5
```

`-w` 回報 `could not find any workflows named …`（workflow 改過名或已刪除）時拿掉 `-w`，看輸出裡的 workflow 欄。

1. 這次失敗和程式碼的行為有關嗎？帳務、額度、外部服務中斷造成的紅燈標成完成並註明原因。
2. 有關的話，看它是否已經修好：同一分支後來的 run 是綠的，或有合併的修正。修好了就標成完成。
3. 分支最後一次 run 仍是紅的時，先查分支還在不在：`gh api repos/<owner/repo>/git/ref/heads/<branch>` 回 404 表示這個 repo 裡沒有這個分支，可能是已經刪掉，也可能是分支在 fork 裡。再用 `gh pr list -R <owner/repo> --head <branch> --state all --json number,state,isCrossRepository` 找它的 PR；`--head` 只比對分支名，fork 來的 PR 也找得到。依 `state` 處理：
   - `OPEN`：PR 還開著，分支還會有新的 run。走第 4 步，不標成完成。
   - `MERGED`：改看預設分支上同一個 workflow 的最新 run，綠的就標成完成。
   - `CLOSED`，或找不到 PR：標成完成並註明。
4. 還沒修好的，提出要怎麼修，等使用者決定；不自己動手改別的 repo。

## 4. Release 通知：一次一個 app

從通知數最少的 app 開始，一個做完再做下一個。每個 app：

1. 讀這些版本的 release notes，整理三類：新功能、要淘汰的功能、重大修正。小修正不列。
2. 每一項用一句白話說明它是什麼，再說它會不會影響使用者：先查使用者自己的設定（home-manager 設定、mise 設定、該工具的設定檔）裡有沒有用到相關功能或設定鍵。
3. 值得採用或需要調整的，列出來問使用者；使用者說晚點再做的，記成使用者自己那份設定所在 repo 的 issue（不是該 app 的上游 repo），不只在對話裡提。
4. 使用者回覆後，把這個 app 的通知標成完成，再做下一個。

## 5. 需要本人處理的

不標成完成。列成清單：每則一行，寫 repo、標題、為什麼需要本人（被請求審查、被點名、被指派），以及建議的下一步。

## 6. 收尾

回報：每組清掉幾則、留下幾則與原因、提議了哪些修正或調整、記了哪些 issue。再用第 1 步同一個查詢取一次清單，確認數量對得上。
