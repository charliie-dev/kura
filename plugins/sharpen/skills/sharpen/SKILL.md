---
name: sharpen
description: "Deepen a short request before acting on it: check the primary sources read-only, then come back with findings and a rewritten request for the user to approve. Use when the user types /sharpen or asks to sharpen a request, or when analysis or debugging starts from one or two lines that nothing has been checked against yet (propose it first, run only after the user agrees); 先查清楚再動手、需求太短先幫我查. Do not use when the research itself is the deliverable, to merely restate the request, to interview the user question by question, for open-ended brainstorming, or when the request is already complete."
---

<!-- Adapted from GGGODLIN/gggodlin-cc-harness and cursor/plugins pstack (MIT; see LICENSE). -->

# Sharpen

單純重述需求只核對「我聽懂了沒」；這支先做功課——查行家在這類任務會看的真實材料——再帶著具體發現回來對齊。對齊時手上有事實，才比單純重述多出資訊。

## 入口

- **使用者直接叫用**（`/sharpen` 或明說）→ 直接進步驟 1。
- **模型自己判斷該用**（分析、除錯開工，需求只有一兩句且這輪還沒查過第一手材料）→ 只有在判斷值得跑時才問一句：「要不要先 sharpen（唯讀查到底，再帶發現回來對齊）？我推薦跑，因為〈一句理由〉。」判斷不需跑時不問、直接照原需求做。使用者同意才進步驟 1；不同意就照原需求做，不再提。

## 步驟

1. **四問。** 針對這個需求各寫一行：
   - 這領域的行家會多做什麼，是使用者沒要求的？
   - 行家會從哪份最原始的材料開始，而不是別人整理過的？
   - 行家會用哪些具體方法與工具？
   - 除了你和使用者之外，什麼東西能證明結果是對的？

   完成判準：四問各有一行，且每行都具體到能去查（點得出檔案、頁面、指令或資料來源）。

2. **唯讀查到底。** 照四問列出的材料逐項實際去查：repo、git log、過去的對話紀錄（裝了 `ccsi` 就用它，沒有就略過並在完成判準記「查不到」）、官方頁面、log、後台畫面等。context 裡若有研究或瀏覽器的路由規則就照它，沒有就用手邊的唯讀工具。只讀：不改檔、不 commit、不送出任何對外訊息、不安裝、不付費、不登入新帳號。界線劃在「有沒有動手改東西」，不在查多深——查深是這支的價值，動手是使用者點頭之後的事。

   完成判準：步驟 1 的每一項都有查到的具體事實（附出處），或明寫「查不到」與試過的來源。

3. **能用唯讀實驗回答的選擇，先試再推薦。** 例如跑既有測試、重播一個 API 讀取、比對兩份原始資料。偏好、產品取捨、花錢與對外動作這類實驗回答不了的，留給使用者。

   完成判準：每個開放選擇都標成「已試，推薦 X（觀察：…）」或「留給你決定」。

4. **帶著發現回來對齊，然後停住。** 輸出四段：
   - **我查到的**：具體事實，每條附出處。
   - **重寫後的需求**：一段，可以直接交給 agent 開工。
   - **比原話多出來的**：一行，列出新增的範圍或驗收方式。
   - **要你決定的**：只列偏好與取捨題，每題附建議。

   停在這裡等使用者點頭再開工。

   完成判準：四段都在；開工前已取得使用者對重寫後需求的回應。
