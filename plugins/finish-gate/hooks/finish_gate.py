"""收尾把關（Stop，Claude Code）。

最終回覆出現下面兩種句子時，以 decision=block 把句子列回給 agent，預設一輪最多一次：
- 把自己的說法標成未查證或推論（「我還沒查」「這是推論」「未實測」「沒測過」「測試還沒跑」）；
- 留下這次工作造成、沒收尾的狀態（分支、worktree、暫存檔、log、session、teammate
  「還停在／還留著／還沒刪」，分支與 worktree 另認「還在」）。
agent 接著二選一：用現有工具與授權當場查證或收尾，或在該句寫明卡點與已經試過什麼。

預設只觀察：FINISH_GATE_MODE 不是 block 時只寫 log（action=would-block），不擋。

0. Threat model：防漂移。誠實的 agent 提早結束，本 gate 逼它逐句做一次決定；不防主動規避。
   型別：提示型。判不出來的分支與內部錯誤一律放行（exit 0、無輸出）。

   比對的是句型，不是語意。一句到「。！？」為止，半形的 ! ? 後面接空白或行尾時也算句末；
   分號不斷句，所以「這點還沒驗證；卡點：…」的卡點和命中在同一句。句型裡的間隔以「單位」計：
   連在一起的英數字（一個英文詞、路徑、被遮掉的引號或行內程式碼）算一個單位，其他字一個字
   一個單位，空白不計。認的句型（各列代表的用詞，完整的在 LABELS、LEFTS 與它們用到的樣式）：
   - 我＋（目前、這次、自己、也、都等，最多三個）＋否定＋（副詞或介詞片語，最多三個）＋查證類
     動詞（查證、驗證、確認、實測、測試、查、核對、檢查、測過、跑過、看過、讀過…）：「我還沒實際
     跑過」「我沒有在你的機器上實測」「原因我沒有查」。介詞片語是「在／到／從＋最多 12 個單位＋
     方位詞或環境／機器／官網／平台／瀏覽器」或「對照／用＋最多 8 個單位＋文件／測試／資料／
     工具／指令／腳本」，裡面可以有頓號。否定詞和動詞之間不容許別的動詞，所以「我沒有修改測試」
     「我沒有在這個 PR 修改測試」「我沒辦法確認」不算。單獨的「跑」「看」後面不能有受詞；「查到／
     查出／看到」是找過而沒有結果，不算；單獨的「讀」不認（刻意沒讀的密鑰不是沒查證）。
   - 這點／以上／這部分…＋（最多 6 個單位）＋否定＋確認／測試／核對，後面沒有受詞：
     「以上都沒確認。」
   - 不帶主詞的狀態，後面沒有受詞：「未查證」「還沒在真機上驗證」「尚未確認」「尚未執行」
     「沒有實際確認」「沒測」「沒測到」「沒查」「沒測過」「沒在 CI 上跑過」「還沒跑」。
     「後面沒有受詞」指後面是句讀、括號、表格線、轉折詞，或當修飾語用：「的＋項目／部分／
     說法／一項…」、「的」加句讀（## 還沒驗證的）。查證／驗證／實測另外可以接「紀錄」，或
     並列另一個標記詞（未驗證與推論）。後面直接接受詞的（「沒有驗證 JWT」「沒有驗證
     `Origin`」「未驗證的使用者」「沒測到任何 mutant」）是在講系統行為，不算；「沒有確認」
     「沒有測試」不帶副詞時可能是名詞（訂單沒有確認），不算；「有沒有跑」是問句，不算。
   - 沒跑測試：否定＋跑／執行＋受詞，而且受詞的前 8 個單位（含行內程式碼）出現測試類的詞
     （測試、檢查、驗證、test、pytest、vitest、unittest、CI、e2e、lint、typecheck、build）：
     「這輪的修改還沒跑測試」「沒有跑 `make test`」。沒有這類詞的是範圍說明（「我沒有跑任何
     寫入指令」）；「沒有再跑一次測試」也不算。
   - 「是／屬於／根據…推論」後面不接字；「是（我）從／依／看／比對…＋最多 20 個單位＋推論
     （出來）的」「只讀…＋最多 10 個單位＋推論」；「我推測／我的推論／我猜」（「我猜你…」是在猜
     使用者的意思，不算）；行首的「推論：」「推論，」、單獨一行的「推論」，或行首的推論並列另一個
     標記詞（推論與假設）；「（推論）」。「推論延遲」「型別推論：」「inference (推論)」「是推論出來
     的」「不是從…推論的」不算。
   - 留尾：還停在＋OBJ、clone 或分支名；還留著／還留在／還掛在／未清理／未收尾＋OBJ；「還沒
     切回／切到」後面緊接分支（main／master／dev／develop／trunk 後面要是句讀、「但」或「分支」，
     所以「還沒切到 dev 環境」不算）；還沒＋刪／清／關／移除＋OBJ；「我沒刪／沒清」＋OBJ（「我
     沒有刪除任何分支」「我沒有清掉你原本的 stash」是範圍說明，不算）；「分支／worktree＋最多
     12 個單位＋還在」（還在做、開發、跑、執行、進行、使用、等、審的不算，「還在背景跑」也是）。
     OBJ 是這次工作會留下的東西（分支、worktree、暫存檔、log、session、teammate、容器…）。
   命中後不算的情形（往前看到上一個逗號、冒號、分號、括號、表格線或「但／不過／可是／
   然而」，往後還在頓號斷開；前後各只看 SPAN 個字元）：
   - 緊鄰前面是「沒有／無／不是／並非」（沒有未驗證的項目），中間可以隔著並列的標記詞
     （沒有推論或未驗證的項目、沒有推論、未驗證的項目），或最多 8 個單位加「或」（沒有錯誤
     或未驗證的項目）；留尾另認前面的「沒有／無」（「無法」「無論」不算），中間最多 8 個
     單位，可以用「或／和／與／及／跟／、」再接三段（沒有 worktree 或分支還留著）；
   - 前面是「剛才／先前…（最多 6 個單位）說／標成／列為」而後面接「的」（剛才說還沒驗證的
     那項）；
   - 命中只是修飾語，被它修飾的東西已經完成：標記句型後面緊接「的」（還沒驗證的兩項已補
     做了），留尾句型在完成的說法之前有「的」（還停在 feat/demo 分支的 clone 已經切回
     main）。留尾的完成只認「已（經）＋切回／刪／清／關／移除／收尾」，「還留著的 worktree 已
     確認可以刪」還沒刪。完成的說法後面還有「的」就不算（已刪除使用者的情境）；「我還沒確認
     舊分支是否已刪除」這種受詞子句裡的「已…」也不算；
   - 推測有了結果，或只是拿來比較：「符合／證實／印證／如我的推測」「和（跟、與）我的推測…」
     「我推測一致／相符／正確／沒錯」「我的推測已證實（驗證、查證、確認、實測）」「我猜錯了」；
   - 命中後面（同一子句、10 個單位內，不跨過「但／不過／可是／然而」）接「：無」（未驗證：無、
     還留著的分支：無）；整句是標題（見下面）而下一行是「無」；兩格的表格列，第一格是標題而第二格
     是「無」（後面的欄都留空時仍算兩格；「無」只答第一格，第二格自己的說法照樣比對）。「無」也
     可以寫成「沒有／none／N/A／0」，後面可以接句讀或括號說明（未驗證：無（以上皆已實測））。
     下一行與第二格的開頭只認清單、引用、表格、括號與粗體記號，「0」後面不能接數字，所以
     「10. …」「1.0.55 …」「0.5 秒」不是「無」，清單編號「0. …」「0) …」也不是；
   - 表格的表頭列：以直線開頭，而且下一行是分隔列（至少一條直線，每一格只有連字號，前後
     可以有冒號）。
   標題有兩種：
   - 只有標記詞（標點、空白與數字不算；可用「與／和／及／或／跟」、頓號或斜線並列，例如「推論與
     未驗證」），後面可以加「的」與「項目／事項／部分／地方／內容」。標記詞是「推論／推測／假設」，
     或否定詞（還沒有、還沒、還未、尚未、仍未、並未、未、沒有、沒，可接「經／經過」）加查證動詞
     （查證、查詢、查核、查、驗證、實測、實跑、確認、測試、測、試、執行、跑，可帶「成功過／過／到／
     完成／完畢」），不帶主詞，所以「尚未測試」「未經驗證」是標題，「我沒有在本機實測」不是。開頭
     的中文序號（二、未驗證）不算。
   - 修飾名詞的片語：動詞（刪、清、關、移除、切回、留著、跑、執行、驗證、確認、測試、推論等，可帶
     「過／完／完成／完畢」）緊接「的」，再接「項目／事項／部分／地方／內容／檔案／目錄／資料夾」、
     OBJ（暫存檔、/tmp/demo 這種完整的名詞也算）或測試類的詞，名詞寫成行內程式碼也算；名詞可以用
     「與／和／及／或／跟」、頓號、逗號或斜線並列，最後可以有冒號；「的」之前沒有「是」、逗號、
     分號或冒號。「還沒刪的分支和 worktree」「還沒跑的測試：」是標題；「測試還沒跑」「還留著
     feat/x 的分支」「這是從設定推論的內容」是完整的說法，表格同一列的「無」答的是別欄。片語寫在
     清單項目裡時是那一項的內容，不是下面各項的標題。
   已交代卡點（EXCUSE）的句子不擋，記在 log 的 excused 欄。卡點要落在句型命中的範圍之外
   （「沒跑…」命中到測試的詞為止：「還沒跑測試因為要登入」算，「還沒跑需要登入的測試」不算；
   「這點…沒確認」「worktree…還在」中間的字不算命中：「worktree 被 hook 擋下所以還在」算）。
   缺憑證的說法例外：句型吃掉它的「沒有」時，憑證名詞收尾子句、而且是「權限」或接在「驗證用的／
   查證用的／實測用的／所需的」後面，那句照樣算缺（我沒有測試權限、我沒有驗證新 token 的權限、
   我沒有驗證用的 token）；「我沒有驗證 token」「我沒有驗證目前使用的 token」「我沒有確認權限
   設定」仍算沒查。
   算數的說法：
   - 「卡點：」（後面接「無」是沒有卡點，不算）；
   - 對使用者的請求或引述：需要你／要你／由你／請你／請在你／等你／麻煩你／照你的／依你的／
     你說（決定、選擇）先不／你沒說／你沒要我／你沒叫我／你沒有授權（「不需要你」「只要你」
     「要你的…」不算）；
   - 要登入（「只要登入」「不需要登入」不算）；登入、憑證、金鑰或 token 過期／失效／逾時；
     「屬於＋最多 4 個單位＋認證／憑證／登入」（那屬於認證診斷）；
   - 「被＋最多 10 個單位＋擋／拒絕」（被 hook 擋下、被 sandbox 拒絕；「會被擋」「可能被擋」
     是在講系統行為，「沒有被擋」「沒被擋」「未被擋」是否定，都不算）；
   - 「需要＋最多 8 個單位＋認證／憑證／核可／授權」；「沒有／缺／拿不到＋最多 8 個單位＋
     憑證、權限、金鑰、密碼、帳號、key、token」（token.json、token_id 這種後面還有識別字或
     副檔名的不算），名詞後面接「是否／有沒有／能不能／會不會／有無／
     可不可以」時不算：「沒有驗證新的 token 是否生效」是沒查，「沒有驗證新 token 的權限」「沒有
     驗證用的 token」才是缺；名詞後面接「問題」或「的」時它只是修飾語，不算那個名詞（沒有權限
     問題、沒有刪 token 的暫存檔；「沒有驗證新 token 的權限」算的是後面的「權限」）；
   - 「要等下次／合併／發版／部署／排程」，或「要等＋最多 24 個單位＋才／後」（要等 PR 合併
     後再刪；「不要等」「不需要等」不算）。
   整句是標題時，底下緊接的清單每一項都有卡點也算已交代。一項的卡點可以寫在它自己的行（連同
   縮排在它底下的行），或寫在它的每個子項目裡；沒有縮排的文字與引用層級的改變結束這個清單。
   同一句出現多次時只列一次，其中任何一次沒交代卡點就算沒交代。

   明文不承諾：
   - 不承諾完整語意，只認上面的繁體中文句型；英文回覆或換個說法不會命中，句型相近的其他意思
     （行首的「推論：1 GPU」、「輸入長度沒有驗證。」、轉述別人的「README 說測試還沒跑」、
     講工具行為的「CI 沒有跑 lint」「那個 job 沒跑」）仍可能命中。誤擋的代價是多一次續跑，
     原樣再結束就放行。卡點也只看字面，「沒有去驗證新的 token」是沒查，仍會當成缺 token 放行。
   - 也會攔到「談論」這些說法的文字（轉述別人的話、給 subagent 的交辦、草稿）。同一行內成對的
     引號（「」『』“”‘’""）與行內程式碼（單或雙反引號）、以及程式碼區塊裡的文字不拿來比對；
     程式碼區塊所在的引用或清單項目一結束，後面的文字就照樣比對；區塊仍等自己的收尾圍欄，
     在那之前的圍欄行不開新的區塊。收尾圍欄照 CommonMark 認：前面沒有清單符號、引用不比開頭
     深、縮排最多比開頭多 3 格。一行的引號字元超過 MAX_QUOTES 時不配對，引號裡的字照比。
   - 不判斷 agent 做不做得到，那由 agent 自己回答；本 gate 只保證列出的句子被它看過一次。
   - 卡點只看說法，不看它是不是推論的內容：「我推論是 token 過期後…，這點未驗證」的「token
     過期」也算卡點，這種句子不擋。
   - 不處理：「無法驗證／沒辦法確認／未能確認」（已經在講做不到）、「待驗證／待確認」（看不出
     等誰）、「還沒 commit／push」（等使用者開口）、「要我…嗎」、只寫計畫沒動手。
   - 只看回覆最後 MAX_TEXT 個字元裡的完整行（之前的部分只用來判斷是不是還在程式碼區塊裡），
     一行只看前 MAX_LINE 個字元，一句每種句型只看前 MAX_MATCHES 個命中。

1. Surface（<state> 預設 ~/.local/state/agent-hooks，FINISH_GATE_STATE_DIR 可改；agent-guard
   對寫入該目錄一律 ask）：
   | Locked | 本檔與 tests（kura plugins/finish-gate，裝在 agent 的 plugin cache） |
   | Editable | agent 的回覆 |
   | Append-only | <state>/finish-gate/log.jsonl：Stop 事件的判定各一行，含列出與被放過的句子（只留
   |             | 非 ASCII 的字） |
   | Human-controlled | plugin 啟用設定、<state>/finish-gate.disabled、env FINISH_GATE_MODE、
   |                  | env FINISH_GATE_TOTAL_CAP（0 等於不擋） |
   狀態：<state>/finish-gate/<session>.json（本輪列過的句子鍵與擋的次數）。新一輪沒被擋就刪除，
   超過 STALE 秒沒動的狀態檔與寫到一半的暫存檔，由之後每一輪的第一次結束清掉（不論那次有沒有
   擋，一次最多看 500 個檔）。只觀察模式不用狀態與上限，同一輪每次結束都各記一行 would-block。
   log 只寫自己擁有的一般檔：不跟 symlink、不寫有其他 hard link 的檔、遇到 FIFO 不等；已經存在
   而權限寬於 0600 的 log 先收緊再寫。超過 LOG_LIMIT 時把它改名成 log.jsonl.1（只留這一代，
   原有的 log.jsonl.1 被取代）再從新檔寫起。
   改名前先鎖住這個滿的檔，再確認它還在原位，所以兩個 session 同時遇到滿檔時只會改名一次；
   檔案系統不支援鎖時不上鎖直接改名，這時仍可能各改名一次。鎖等不到就這一行不寫：寫一行
   最多兩輪，每輪試 LOCK_TRIES 次、每次隔 LOCK_PAUSE 秒，合計約 1 秒。寫入時檔案還沒超過
   LOG_LIMIT 才寫，所以每個檔最多是 LOG_LIMIT 加上最後寫進去的幾行（同時結束的 session 各
   一行），兩個檔合計約 LOG_LIMIT 的兩倍。回覆與 session id 裡的控制字元、雙向文字、行分隔
   符號在比對與記錄之前就去掉，所以不會進到列回給 agent 的句子與 log。
   寫進 log 的句子只留非 ASCII 的字：看得見的 ASCII 字元連同夾在中間的空白，每一段換成 ***。
   gate 不辨認憑證的格式，所以用 ASCII 寫的憑證和網址、路徑、指令一樣進不了 log。句型本身是
   中文，命中的說法還看得到；它講的對象（路徑、分支名、指令）要用那一行的 session 與 ts 到
   Claude Code 的 transcript 看原句。非 ASCII 的字不遮，用中文寫的密碼會照原文寫入。列回給
   agent 的句子不遮，那是它剛寫在回覆裡的字。
   沒有 log 的情況：sentinel 停用、非 Stop 事件、內部錯誤、<state>/finish-gate 不是可用的目錄、
   log.jsonl 不是自己的一般檔、log 滿了而 log.jsonl.1 是目錄（無法改名）或鎖等不到。skip-* 不掃
   回覆，所以那幾行沒有句子。

   Locked 面三路徑：
   - bootstrap：使用者從 kura marketplace 安裝並啟用 finish-gate（此時只觀察）；要擋再把
     FINISH_GATE_MODE=block 放進 settings.json 的 env。
   - update：本檔改在 kura 走 commit／PR，再由使用者更新 plugin。
   - recovery：建立 finish-gate.disabled 立即放行，拿掉 FINISH_GATE_MODE 回到只觀察，或停用
     plugin。

2. 放行綁狀態：每個沒被放過的句子去掉數字、空白與標點後取雜湊當鍵。同一輪裡擋過之後再次
   結束時，被標記的句子全都列過（agent 維持原說法）就放行（release-seen）；有沒列過的句子，
   未達上限才再擋，否則放行（release-cap）。上限 TOTAL_CAP 預設 1：一輪只擋一次。有上限，所以
   型別只能是提示型。block 訊息一次最多列 MAX_ITEMS 句，只有列出的句子記為列過。每句最多列
   240 字，句子更長時列命中附近的一段。
   一輪＝stop_hook_active 為 false 的那次結束，到下一次 false 之前；同一輪的狀態在放行後保留，
   所以別的 Stop hook 讓這一輪繼續時，不會重擋、上限也不歸零。
   狀態寫不進去，或續跑時狀態檔在卻讀不回來，就不擋（release-nostate）：記不住自己擋過的 gate
   沒有放行條件。Claude Code 另有連續 8 次續跑的上限，但計數在每次工具呼叫後歸零，不能當作
   一輪的上限。

3. 繞行場景（提示型，全部接受；log 可事後檢視）：
   | 做法 | 結果 |
   | 被擋後原樣再結束 | 設計上放行，記 release-seen |
   | 換個說法避開比對 | 不命中；log 的命中數下降看得出來 |
   | 句子塞「卡點：」或「請你…」但內容空洞 | 放過，句子記在 log 的 excused 欄 |
   | 留一個背景工作或排程 | 略過（session 是暫停，不是結束），記 skip-paused |
   | 把但書寫成英文，或放進引號、程式碼區塊 | 不命中 |

4. 略過：plan mode（skip-plan）、有 background_tasks 或 session_crons（skip-paused）、
   last_assistant_message 不是字串（skip-nomessage）、非 Stop 事件。hooks.json 以
   --agents claude 限定 Claude Code：last_assistant_message 是它的 Stop payload 欄位。
   session_crons 不分一次性（recurring=false）與週期性：官方文件把兩者都定義成「session 會
   再被喚醒」。副作用是掛著週期性排程（/loop、CronCreate）的 session，每次結束都算暫停，
   整個 session 都不判。
   Claude Code 2.1.356 實測：執行中的背景 shell 會列在 background_tasks（type=shell、
   status=running），它跑完會再觸發一輪 Stop，那時才判定；已經回覆、待命中的 teammate 不在
   background_tasks 裡，所以「teammate 還沒關」會被判定。
   OBJ 與分支名看整句，測試類的詞看「跑／執行」後面的受詞，標題看片語的名詞，三者都含行內
   程式碼（不含引號裡的字），因為路徑、分支名與指令常寫在裡面；句型與卡點看遮掉引號與行內程式碼
   後的句子（遮掉的字仍佔位置，所以寫成行內程式碼的受詞還是受詞）。
"""

from __future__ import annotations

import bisect
import fcntl
import hashlib
import itertools
import json
import os
import re
import stat
import sys
import time
from pathlib import Path

TOTAL_CAP = 1  # FINISH_GATE_TOTAL_CAP：一輪最多擋幾次
MAX_ITEMS = 6  # block 訊息與 log 各列幾句
MAX_SEEN = 200  # 狀態檔最多記幾個句子鍵
MAX_STATE = 16_384  # 狀態檔讀回的位元組上限
MAX_TEXT = 200_000  # 只看回覆最後這麼多字元
MAX_LINE = 4_000  # 一行只看前這麼多字元
MAX_QUOTES = 200  # 一行的引號字元超過這個數就不做引號配對（避免平方時間）
MAX_MATCHES = 20  # 一句裡每種句型只看前幾個命中
SPAN = 200  # 命中前後各看這麼多字元找否定、回指與完成的說法
LOG_LIMIT = 512 * 1024  # log 超過這個大小就改名成 log.jsonl.1，從新檔寫起
LOCK_TRIES = 10  # 改名前等滿檔的鎖：每輪最多試這麼多次，每次隔 LOCK_PAUSE 秒；寫一行最多兩輪
LOCK_PAUSE = 0.05
STALE = 2 * 86400  # 狀態檔超過這麼久沒動就清掉
MASK = "\ufffc"  # 引號與行內程式碼裡的字換成它：不拿來比對，但仍佔位置
_SESSION_RE = re.compile(r"[^A-Za-z0-9_-]")
# 控制字元、雙向文字與行分隔符號：讀的人看不到，卻會改變顯示，或把一行 log 斷成兩行
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]")

_D = r"，,、。；;：:（）()|｜"  # 子句與片語不跨過這些
_DH = r"，,。；;：:（）()|｜"  # 同上，但頓號可以留在片語裡（在 A、B 或 C 上）
_W = r"A-Za-z0-9_.\-/" + MASK  # 連在一起的這些字算一個單位：英數詞、路徑、被遮掉的一段


def _unit(stop: str) -> str:
    """One unit of a gap: a whole run of _W characters, or one other character that is not in stop."""
    return r"(?:(?<![" + _W + r"])[" + _W + r"]+(?![" + _W + r"])|[^\s" + _W + stop + r"])"


def _gap(lo: int, hi: int, stop: str = _D, lazy: bool = True) -> str:
    """lo to hi units with free spaces. A position starts at most one unit, so a gap costs linear time;
    never put one next to another whitespace repeat."""
    return r"(?:\s*" + _unit(stop) + r"){" + f"{lo},{hi}" + r"}" + ("?" if lazy else "") + r"\s*"


_NOT = r"(?:尚未|沒有|沒|並未|未)"  # 「還沒」是 _SUBJ_ADV 的「還」加「沒」
_NOT_YET = r"(?:還沒有|還沒|還未|尚未)"
_NEG = r"(?:還未|尚未|(?<!有)沒有|沒)"  # 不帶主詞時「有沒有」是問句
_SUBJ_ADV = r"(?:目前|這邊|自己|也|都|還|這次|暫時)"
_ADV = r"(?:實際|直接|親自|逐一|另外|再|重新|完整|真的)"
_PP = (
    r"(?:(?:在|到|從)" + _gap(0, 12, _DH) + r"(?:上|裡|中|內|端|環境|機器|機|官網|平台|瀏覽器)"
    r"|(?:對照|用)" + _gap(0, 8, _DH) + r"(?:文件|測試|資料|工具|指令|腳本))"
)
_MOD = r"(?:" + _ADV + r"|" + _PP + r")"
# 後面沒有受詞：句讀、括號、表格線、轉折詞或句尾。
_END = r"(?=\s*(?:$|[。．.，,、；;：:！!？?（）()\]】|｜]|但|不過|可是|然而))"
# 可以帶受詞的查證動詞，以及後面不能有受詞的「跑」「看」。
_VERB = (
    r"(?:查證|驗證(?![碼器])|確認(?![信鍵框])|實測|實跑|測試(?!環境|檔|資料|帳號|機|用|計畫|案例|套件|框架)"
    r"|試過|測過|跑過|看過|讀過|查(?![證到出])|核對|核實|檢查(?!清單|表|點|工具)"
    r"|實際執行|實際打開|實際開(?![始發放會])|測(?![試過量])"
    r"|(?:跑(?![完過去到成出])|(?:打開)?看)" + _END + r")"
)
_CLAIM_NOUN = (
    r"(?:有|是|[:：]|項目|事項|部分|地方|說法|假設|結論|內容|推論|推測|數字|東西|點"
    r"|[一二兩三四五六七八九十幾這那\d]+\s*(?:項|件|點|處))"
)
_AND = r"與和及或跟"  # 並列兩個標記詞的連接字
_LW = r"(?:推論|推測|假設|(?:尚未|還沒|未)(?:驗證|查證|實測|確認))"  # 標記詞
# 當修飾語用：後面是「的＋名詞」或「的」加句讀
_OF = r"(?=的\s*(?:" + _CLAIM_NOUN + r"|$|[。．.，,、；;！!？?）)\]】|｜]))"
_OPEN = r"(?:" + _END + r"|" + _OF + r")"
# (句型, 樣式, 還要有什麼)：test＝命中那一段有測試類的詞。樣式裡的 why 是夾在中間、可以寫卡點的字
LABELS = [
    ("first", re.compile(r"我" + _SUBJ_ADV + r"{0,3}" + _NOT + _MOD + r"{0,3}" + _VERB), None),
    (
        "this",
        re.compile(
            r"(?:這點|這一點|這部分|這項|這件事|這段|以上|上述|以下|其餘)(?P<why>" + _gap(0, 6) + r")" + _NOT + _MOD + r"{0,3}"
            r"(?:確認|測試|核對)(?:過|完成|完畢)?" + _END
        ),
        None,
    ),
    (
        "status",
        re.compile(
            r"(?:還沒有|還沒|還未|尚未|仍未|並未|未|(?<!有)沒有|沒)(?:經過|經)?" + _MOD + r"{0,2}(?:查證|驗證|實測)"
            r"(?:過|到|完成|完畢)?(?:" + _OPEN + r"|(?=紀錄|記錄)|(?=\s*[" + _AND + r"/／]\s*" + _LW + r"))"
            r"|" + _NOT_YET + _MOD + r"{0,2}(?:確認|測試|執行)(?:過|完成|完畢)?" + _OPEN
            + r"|(?:(?<!有)沒有|沒)" + _MOD + r"{1,2}(?:確認|測試)" + _OPEN
            + r"|" + _NEG + _MOD + r"{0,2}(?:測試過|測(?:過|到)?|試過|跑(?:過|成功過)?|實跑|確認過|查(?:過|詢|核)?)" + _OPEN
        ),
        None,
    ),
    (
        "run",  # 沒跑測試：受詞裡要有測試類的詞
        re.compile(
            _NEG + r"(?:實際|親自|" + _PP + r"){0,2}(?:跑|執行)過?(?![完去到成出])(?P<obj>" + _gap(1, 8, lazy=False) + r")"
        ),
        "test",
    ),
    (
        "derived",  # 「是從設定推論的」「是我看原始碼推出來的」「只讀程式碼推論」
        re.compile(
            r"(?<!不)是我?(?:從|由|依|照|按|根據|憑|看|讀|比對)" + _gap(1, 20) + r"(?:推論|推測|推斷|推估|推)(?:出來)?的"
            r"|只(?:讀|看|憑|靠)" + _gap(1, 10) + r"(?:推論|推測|推斷)" + _END
        ),
        None,
    ),
    (
        "inferred",
        re.compile(
            r"(?<!不)(?:是|屬於|純屬|出於|基於|根據)(?:推論|推測|推斷|猜測)"
            r"(?:而已)?(?![\u4e00-\u9fffA-Za-z])"
        ),
        None,
    ),
    ("guess", re.compile(r"我(?:的)?(?:推論|推測|推斷|猜)(?!一致|相符|正確|沒錯|想|你|您)"), None),
    (
        "heading",  # 只在行首
        re.compile(r"^[\s>#\-+\d.)|｜]*(?:推論|推測)(?=[:：，,]|\s*$|\s*[" + _AND + r"、/／]\s*" + _LW + r")"),
        None,
    ),
    ("paren", re.compile(r"(?<![A-Za-z] )(?<![A-Za-z])[（(](?:推論|推測)[）)]"), None),
]
_DEL = r"(?:刪|清(?![楚單晰])|關(?![係聯於鍵注心連])|移除|收尾)"
# 「我沒有刪除任何分支」「我沒有清掉你原本的 stash」是範圍說明，不是沒收尾
_SCOPE = r"(?![除掉閉理過]{0,2}\s*(?:任何|其他|別人|你的|你原本))"
_BRANCH = r"(?:feat|feature|fix|chore|docs|ci|hotfix|release)/[\w.-]+"
# (句型, 樣式, 同句還要有什麼)：obj＝OBJ；place＝OBJ、clone 或分支名；switch＝後面緊接分支
LEFTS = [
    ("stay", re.compile(r"(?:還|仍|仍然|依然)停在"), "place"),
    ("kept", re.compile(r"(?:還|仍)(?:留|掛)在|還留著|仍留著|還留有|留著沒清|未清理|未收尾"), "obj"),
    ("switch", re.compile(_NOT_YET + r"(?:切回|切到)"), "switch"),
    ("undone", re.compile(_NOT_YET + _DEL + r"|我(?:也|都)?(?:沒有|沒)" + _DEL + _SCOPE), "obj"),
    (
        "exists",
        re.compile(
            r"(?:分支|(?<![A-Za-z])(?:branch(?:es)?|worktrees?))(?!保護|策略|規則|名稱)(?P<why>" + _gap(0, 12, r"。；;，,")
            + r")還在(?!(?:背景)?(?:開發|跑|執行|進行|使用|用|等|審|做))",
            re.I,
        ),
        None,
    ),
]
_OBJ_EN = (
    r"(?<![A-Za-z])(?:branch(?:es)?|worktrees?|stash|logs?|sessions?|panes?|teammates?|subagents?|containers?)"
    r"(?![A-Za-z])"
)
_OBJ = r"分支|暫存|日誌|背景工作|背景程式|容器|測試訊息|測試資料|測試檔|/tmp|" + _OBJ_EN
OBJ = re.compile(_OBJ, re.I)
PLACE = re.compile(
    _OBJ + r"|儲存庫|(?<![A-Za-z])(?:clones?|checkouts?|repos?)(?![A-Za-z])|(?<![\w/])" + _BRANCH, re.I
)
# 「沒跑…」的受詞是不是測試：看受詞那一段的原文（含行內程式碼）
TEST = re.compile(r"測試|檢查|驗證|(?<![A-Za-z])(?:(?:py|vi|unit)?tests?|ci|e2e|lint|typecheck|build)(?![A-Za-z])", re.I)
# 「還沒切回／切到」後面緊接的對象：主線分支名（後面是句讀或「但」）、分支名，或 8 個單位內的「…分支」。
_HERE = r"(?=`?\s*(?:$|[。．.，,、；;：:！!？?（）()\]】|｜]|但))"
SWITCH_TO = re.compile(
    r"\s*(?:`\s*)?(?:(?:main|master|dev|develop|trunk)" + _HERE + r"|" + _BRANCH + r")"
    r"|" + _gap(0, 8) + r"(?:分支|[A-Za-z0-9_.\-/]*branch)",
    re.I,
)
# key、token 後面還有識別字或副檔名的字元時（token.json、token_id、key/value）不是憑證名詞
_CRED = r"(?:憑證|權限|金鑰|密碼|帳號|[A-Za-z0-9_.\-/]*(?:key|token)s?(?![A-Za-z0-9_\-/]|\.[A-Za-z0-9]))"
# 缺憑證。名詞後面接問句是沒查（沒有驗證新的 token 是否生效）；接「問題」或「的」時名詞只是修飾語
# （沒有權限問題、沒有刪 token 的暫存檔），「沒有驗證新 token 的權限」靠後面的「權限」算
_LACK = (
    r"(?:沒有|缺|拿不到)" + _gap(0, 8, r"，,。；;") + _CRED
    + r"(?!\s*(?:是否|有沒有|能不能|會不會|有無|可不可以|問題|的))"
)
# 句型吃掉「沒有」時，只認名詞收尾子句、而且是「權限」或接在「驗證用的／查證用的／實測用的／所需的」
# 後面的缺憑證說法：「我沒有測試權限」「我沒有驗證新 token 的權限」「我沒有驗證用的 token」是缺；
# 「我沒有驗證 token」「我沒有驗證目前使用的 token」「我沒有確認權限設定」是沒查
LACK_WHOLE = re.compile(
    r"(?:沒有|缺|拿不到)" + _gap(0, 8, r"，,。；;") + r"(?:權限|(?:(?<=驗證|查證|實測)用|所需)的\s*" + _CRED + r")" + _END,
    re.IGNORECASE,
)
_NONE = r"(?:目前|現在|暫時)?(?:無|沒有|none|n/?a|0(?![.．]?\d)(?![.)．）]\s))"  # 0.5、10.0.0.5、清單編號 0. 不是「無」
_NONE_END = r"(?=[\s*|｜]*(?:$|[。.，,；;：:）)（(]))"  # 「無」後面只能是句讀或括號說明
# 同一句已經交代卡點：不擋。只收指向使用者或外部事件的說法，主題詞（登入流程、憑證更新）不算。
EXCUSE = re.compile(
    r"卡點[:：](?!\s*" + _NONE + _NONE_END + r")"  # 「卡點：無」是沒有卡點
    r"|(?<!不)需要你|(?<!需)(?<!只)要你(?!的)|(?<!理)由你|請你|請在你|等你|麻煩你|照你的|依你的|你(?:說|決定|選擇)(?:先)?不"
    r"|你沒(?:有)?(?:說|要我|叫我|授權)"
    r"|(?:得先|必須|(?<!只)(?<!不需)要)(?:使用者)?(?:先)?(?:重新)?登入(?!的)"
    r"|(?:登入|憑證|金鑰|token)\s*(?:已經|已)?(?:過期|失效|逾時)(?!的)"
    r"|屬於" + _gap(0, 4) + r"(?:認證|憑證|登入)|(?<!會)(?<!可能)(?<!沒有)(?<!沒)(?<!未)被" + _gap(0, 10) + r"(?:擋|拒絕)"
    r"|(?<!不)需要" + _gap(0, 8, r"，,。；;") + r"(?:認證|憑證|核可|授權)(?!的)"
    r"|(?<!不)(?<!不需)(?:要|得)等\s*(?:下次|下一次|合併|merge|發版|發布|上線|部署|排程)"
    r"|(?<!不)(?<!不需)(?:要|得)等(?!於)" + _gap(0, 24, r"，,。；;") + r"(?:才|後)"
    r"|" + _LACK,
    re.I,
)
_CLAUSE = re.compile(r"[，,、：:；;（）()|｜]|但|不過|可是|然而")
_CONN = r"或和與及跟、"  # 並列名詞的連接字
_SEG = r"(?:\s*" + _unit(_DH + _CONN) + r"){0,8}\s*"  # 一段名詞：最多 8 個單位，裡面沒有連接字
_NEG_ADJ = re.compile(
    r"(?:沒有|無|不是|並非)(?:任何|其他)?(?:一項)?"
    r"(?:\s*" + _LW + r"的?\s*[" + _AND + r"、/／]|(?:\s*" + _unit(_D + r"或") + r"){1,8}\s*或){0,3}\s*$"
)
# 留尾：沒有 worktree 或分支還留著
_NEG_LEAD = re.compile(r"(?:沒有|無(?![法論]))" + _SEG + r"(?:[" + _CONN + r"]" + _SEG + r"){0,3}$")
_SAID = re.compile(r"(?:剛才|先前|原本|稍早|上次|之前)" + _gap(0, 6, r"，,。") + r"(?:說|提到|標成|標為|列為)\s*$")
_GONE = re.compile(r"已(?:經)?(?:切回|" + _DEL + r")")
_DONE = re.compile(_GONE.pattern + r"|已(?:經)?(?:驗證|查證|確認|實測)|(?:驗證|查證|確認|實測)過了|補做了")
_CONFIRMED = re.compile(r"(?:符合|證實了?|印證了?|(?<!例)如|和|跟|與)\s*$")
# 推測有了結果：我的推測已證實、我猜錯了。「我推測已確認的項目不變」的「已確認」是推測的內容，所以前者只認「我的」
_SETTLED = re.compile(
    r"我的(?:推論|推測|推斷|猜測)\s*已(?:經)?(?:驗證|查證|確認|實測|證實)|我(?:的)?(?:推論|推測|推斷|猜測?)錯了"
)
# 未驗證的項目：無。中間的字不能開始一個轉折詞：「還沒驗證但已知問題：無」的「無」答的是別的事
_NONE_AFTER = re.compile(
    r"(?:\s*(?!但|不過|可是|然而)" + _unit(_D) + r"){0,10}?\s*[:：]\s*" + _NONE + _NONE_END, re.I
)
_NONE_LINE = re.compile(
    r"^[\s>]*(?:(?:[-*+]|\d+[.)])\s+)?(?:[*|｜（(]\s*)*" + _NONE + _NONE_END, re.I
)  # 開頭只能是引用、清單、表格、括號與粗體記號；相鄰的重複不會吃同一段空白
_LETTERS = re.compile(r"[\W\d_]+")
# 標題用的標記詞：推論類的詞，或否定詞加查證動詞（status 句型認得的那些），不帶主詞與副詞。
# 各選項互不重疊，一串字只有一種拆法：整句比對失敗時不會把每種拆法都試一遍
_HW = (
    r"(?:推論|推測|假設|(?:還沒有|還沒|還未|尚未|仍未|並未|未|沒有|沒)(?:經過|經)?"
    r"(?:查證|查詢|查核|查|驗證|實測|實跑|確認|測試|測|試|執行|跑)(?:成功過|過|到|完成|完畢)?)"
)
# 標題：整句只有並列的標記詞，後面可以加「的」與一個泛稱；開頭的中文序號（二、未驗證）不算
_HEADING = re.compile(
    r"[一二三四五六七八九十]{0,3}(?:[" + _AND + r"]?" + _HW + r")*的?(?:項目|事項|部分|地方|內容)?"
)
_LIST_ITEM = re.compile(r"^\s*(?:>\s*)*(?:[-*+]|\d+[.)])\s+")
_TABLE_ROW = re.compile(r"^\s*(?:>\s*)*\|")
_RULE_CELL = re.compile(r":?-+:?")
_QUOTE_CHARS = "「『“‘\"`"
_NO_QUOTES = {ord(c): " " for c in _QUOTE_CHARS}
QUOTED = re.compile(r"「[^」\n]*」|『[^』\n]*』|“[^”\n]*”|‘[^’\n]*’|\"[^\"\n]*\"|``(?:[^`\n]|`(?!`))*``|`[^`\n]*`")
# 一句＝到「。！？」或後面接空白、行尾的半形 ! ? 為止；分號不斷句。成對的引號與行內程式碼
# 整段算在句子裡，裡面的標點不斷句。
_SENT = re.compile(
    r"(?:「[^」\n]*」|『[^』\n]*』|“[^”\n]*”|‘[^’\n]*’|\"[^\"\n]*\"|``(?:[^`\n]|`(?!`))*``|`[^`\n]*`"
    r"|[^。！？!?]|[!?](?!\s|$))+(?:[。！？]|[!?](?=\s|$))?"
)
# 圍欄：前面可有引用符號與清單符號；反引號圍欄的說明文字裡不能再有反引號。
_FENCE = re.compile(r"^(?:\s*>)*\s*(?:(?:[-*+]|\d+[.)])\s+)?(?:(`{3,})([^`]*)|(~{3,})(.*))$")
_QUOTE_MARKS = re.compile(r"(?:\s*>)*")
_LEADING_QUOTE = re.compile(r"(?:> ?)*")  # 縮排在清單項目底下的引用屬於那一項，不算換了一層引用
_ITEM_MARK = re.compile(r"\s*(?:[-*+]|\d+[.)])\s+")

REASON = (
    "finish-gate：最終回覆把下列句子標成未查證或推論，或留下沒收尾的狀態，卻沒有寫出卡點。"
    "逐句擇一處理後再結束：\n"
    "1. 用現有工具與既有授權現在就查證、做實驗或收尾，回覆時直接寫結果。\n"
    "2. 確實需要使用者或外部事件時，在該句（標題則在它底下每一項）加上「卡點：」並寫明原因"
    "（登入或憑證、需要核可的對外或不可逆動作、尚未發生的外部事件）以及已經試過什麼。\n"
    "句子是轉述別人的說法、或不是你自己的主張時，原樣再結束一次即可。\n"
    "句子：\n"
)


def _int_env(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, ""))
    except ValueError:
        return default


def state_dir() -> Path:
    return Path(os.environ.get("FINISH_GATE_STATE_DIR") or os.path.expanduser("~/.local/state/agent-hooks"))


def gate_dir() -> Path | None:
    """<state>/finish-gate as a real directory, or None (then nothing is written)."""
    d = state_dir() / "finish-gate"
    try:
        d.mkdir(mode=0o700, parents=True, exist_ok=True)
        if stat.S_ISDIR(os.lstat(d).st_mode):
            return d
    except OSError:
        pass
    return None


# mark character, mark length, quote depth, list item indent, column, and whether it still hides its lines
Fence = tuple[str, int, int, int, int, bool]


def _indent(text: str) -> int:
    text = text.expandtabs(4)
    return len(text) - len(text.lstrip())


def _fence_step(fence: Fence | None, line: str) -> tuple[Fence | None, bool]:
    """The fence state after line, and whether line itself is a fence line, which is never prose.

    A fence stops hiding lines when the quote or list item it opened in ends: on a line with fewer
    quote marks, or, for a fence on a list item's first line, on a non-blank line indented less
    than the item. It still waits for its own closer, and until then a fence line opens nothing,
    so every line it does not hide is one that a fence ended only by its closer hid too.

    A closer stands alone, as in CommonMark: after no list marker, in no deeper quote and at most 3
    columns further in than the opener. Other fence lines inside are the block's own text."""
    q = _QUOTE_MARKS.match(line)
    depth, rest = q.group(0).count(">"), line[q.end() :]
    m = _FENCE.match(line)
    mark, info = ((m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))) if m else ("", "")
    item = _ITEM_MARK.match(rest) if m else None
    if fence is not None:
        same = m and not item and mark[0] == fence[0] and len(mark) >= fence[1] and not info.strip()
        if same and depth <= fence[2] and _indent(rest) <= fence[4] + 3:
            return None, True
        if fence[5]:
            shallower = fence[3] and rest.strip() and _indent(rest) < fence[3]
            if depth >= fence[2] and not shallower:
                return fence, False
        return (*fence[:5], False), bool(m)
    if m:
        content = len(item.group(0).expandtabs(4)) if item else 0
        return (mark[0], len(mark), depth, content, content or _indent(rest), True), True
    return None, False


def prose_lines(text: str) -> list[str]:
    """Non-empty lines outside fenced code among the whole lines of the last MAX_TEXT characters, cut to MAX_LINE."""
    out: list[str] = []
    fence: Fence | None = None
    tail = text
    if len(text) > MAX_TEXT:
        # the newline before the window's first character, or the one that ends the line it falls in
        cut = text.find("\n", len(text) - MAX_TEXT - 1)
        cut = len(text) if cut < 0 else cut
        start = 0
        while start < cut:  # the dropped head is read a line at a time, only for its fence state
            end = text.find("\n", start, cut)
            end = cut if end < 0 else end
            fence, _ = _fence_step(fence, _CONTROL.sub("", text[start : min(end, start + MAX_LINE)]))
            start = end + 1
        tail = text[cut + 1 :]
    for line in tail.split("\n"):
        line = _CONTROL.sub("", line[:MAX_LINE])  # invisible to the reader, so not part of the words
        fence, fenced = _fence_step(fence, line)
        if fenced or (fence is not None and fence[5]) or not line.strip():
            continue
        if sum(line.count(c) for c in _QUOTE_CHARS) > MAX_QUOTES:
            line = line.translate(_NO_QUOTES)  # too many to pair in linear time: read as plain words
        out.append(line)
    return out


def sentences(line: str) -> list[str]:
    """Sentences of one line; a quoted span stays whole even with sentence punctuation inside."""
    return [m.group(0).strip() for m in _SENT.finditer(line) if m.group(0).strip()]


def _hide(quoted: re.Match) -> str:
    return MASK * len(quoted.group(0))


def _hide_quote(quoted: re.Match) -> str:
    return quoted.group(0) if quoted.group(0)[0] == "`" else _hide(quoted)


def masked(sent: str) -> tuple[str, str]:
    """(code, bare), without emphasis marks and of one length: quoted spans are MASK in both, inline code in bare."""
    plain = sent.replace("*", "")
    return QUOTED.sub(_hide_quote, plain), QUOTED.sub(_hide, plain)


def _table_rule(line: str) -> bool:
    """A table's delimiter row: at least one pipe, and nothing but cells of dashes with optional colons."""
    row = line.lstrip("> \t").strip()
    return "|" in row and all(_RULE_CELL.fullmatch(cell.strip()) for cell in row.strip("|").split("|"))


def _done_after(after: str, left: bool) -> bool:
    """A completion later in the clause of the thing the match only describes (還留著的 worktree 已刪)."""
    for d in (_GONE if left else _DONE).finditer(after):
        if "的" in after[d.end() :]:
            continue  # 已刪除使用者的情境: the completion itself only describes a noun
        if "的" in after[: d.start()] if left else after.startswith("的"):
            return True
    return False


def _own_match(bare: str, code: str, name: str, pattern: re.Pattern, need, cuts, left: bool, begin: int = 0):
    """First match from begin on that is the agent's own open claim: not negated, not "none", not done, not a
    back-reference."""
    starts, hard_ends = cuts
    for m in itertools.islice(pattern.finditer(bare, begin), MAX_MATCHES):
        if need == "test" and not TEST.search(code, m.start("obj"), m.end("obj")):
            continue
        i = bisect.bisect_right(hard_ends, m.start())
        j = bisect.bisect_left(starts, m.end())
        lead = bare[max(hard_ends[i - 1] if i else 0, m.start() - SPAN) : m.start()]
        after = bare[m.end() : min(starts[j] if j < len(starts) else len(bare), m.end() + SPAN)]
        if _NEG_ADJ.search(lead) or _NONE_AFTER.match(bare, m.end()) or _done_after(after, left):
            continue
        if after.startswith("的") and _SAID.search(lead):
            continue
        if name == "guess" and (_CONFIRMED.search(lead) or _SETTLED.match(bare, m.start())):
            continue
        if left and _NEG_LEAD.search(lead):
            continue
        if need == "switch" and not SWITCH_TO.match(code, m.end()):
            continue
        return m
    return None


_SEP = _AND + r"、,，/／"  # 並列用的連接字與記號
# 片語裡的名詞：泛稱、檔案類、OBJ 與測試類的詞。這裡整格都要配得上，所以 _OBJ 的字首寫成完整的
# 名詞（暫存檔＝暫存＋檔、測試檔＝測試＋檔、/tmp/demo 整段），而且各選項互不重疊，一串字只有一種拆法
_NOUN = (
    r"(?:項目|事項|部分|地方|內容|檔案|檔|目錄|資料夾|分支|暫存|日誌|背景工作|背景程式|容器|測試訊息|測試資料"
    r"|/tmp[A-Za-z0-9._/\-]*(?![A-Za-z0-9._/\-])|" + _OBJ_EN + r"|" + TEST.pattern + r")"
)
_VERB_END = (
    r"(?:刪除?|刪掉|清(?:掉|理|除)?|關(?:閉|掉)?|移除|切回|切到|留著|留有|收尾"
    r"|跑|執行|驗證|查證|實測|確認|測試|核對|核實|檢查|試|測|看|讀|查|推論|推測|推斷)(?:過|完成|完畢|完)?"
)
# 修飾名詞的片語：動詞緊接「的」再接並列的名詞。「還留著 feat/x 的分支」的「的」在受詞裡，
# 「這是從設定推論的內容」是判斷句，兩者都是完整的說法
_PHRASE = re.compile(
    r"[^，,；;：:。是|｜]*" + _VERB_END + r"的" + _NOUN + r"(?:[" + _SEP + r"]?" + _NOUN + r")*[:：]?", re.I
)
_CODE_NOUN = re.compile(r"`+\s*" + _NOUN + r"+\s*`+", re.I)  # 一串名詞：暫存檔＝暫存＋檔


def _hide_all_but_nouns(quoted: re.Match) -> str:
    """Inline code that holds one of the nouns stays (還沒刪的 `/tmp/demo`)."""
    return quoted.group(0) if _CODE_NOUN.fullmatch(quoted.group(0)) else _hide(quoted)


def _is_heading(text: str, item: bool = False) -> bool:
    """text names what follows it, a list or the next cell: label words alone, or a 的 noun phrase. In a list
    item the phrase is that item's own content (- 還沒刪的 worktree)."""
    if _HEADING.fullmatch(_LETTERS.sub("", text.replace(MASK, "x"))):
        return True
    return not item and bool(_PHRASE.fullmatch(re.sub(r"[\s*_`]+", "", text)))


def _has_blocker(code: str, bare: str) -> bool:
    """A blocker outside the words that make a pattern match, except a missing permission whose 沒有 a claim
    pattern takes, as in 我沒有測試權限 (LACK_WHOLE)."""
    rest = list(bare)
    for name, pattern, _ in LABELS + LEFTS:
        for m in itertools.islice(pattern.finditer(bare), MAX_MATCHES):
            end = m.end()
            if name == "run" and (test := TEST.search(code, m.start("obj"), end)):
                end = test.end()  # the object takes 8 units, so words after the test can be the blocker
            rest[m.start() : end] = " " * (end - m.start())
            if "why" in pattern.groupindex:  # worktree 被 hook 擋下所以還在
                rest[m.start("why") : m.end("why")] = m.group("why")
    for m in itertools.islice(LACK_WHOLE.finditer(bare), MAX_MATCHES):
        rest[m.start() : m.end()] = bare[m.start() : m.end()]
    return bool(EXCUSE.search("".join(rest)))


def classify(sent: str, first: bool, item: bool = False) -> dict | None:
    """{"kind", "excused", "heading", "span"} when the sentence is an unverified label or a leftover, else None."""
    code, bare = masked(sent)
    shown = QUOTED.sub(_hide_all_but_nouns, code)
    cells = [c.strip() for c in re.split(r"[|｜]", shown.lstrip("> \t"))]
    # 外側的直線前後是空字串；中間的空格是一欄，「| 未驗證 | | 無 |」是三欄
    cells = cells[1:] if cells and not cells[0] else cells
    cells = cells[:-1] if cells and not cells[-1] else cells
    if len(cells) > 2 and not any(cells[2:]):
        cells = cells[:2]  # 後面留空的欄不算：「| 未驗證 | 無 | |」答的仍是第一格
    # 「| 未驗證 | 無 |」答的是第一格；第一格是完整的說法時（| 測試還沒跑 | 無 |），「無」答的是另一欄。
    # 答過的只有第一格：「| 未驗證 | 無（CI 還沒跑） |」的第二格另有說法
    answered = 0
    if len(cells) == 2 and _NONE_LINE.match(cells[1]) and _is_heading(cells[0]):
        answered = shown.index(cells[0]) + len(cells[0])
    # a clause ends at any of these; looking back, the enumeration comma does not end it
    starts, hard_ends = [], []
    for c in _CLAUSE.finditer(bare):
        starts.append(c.start())
        if c.group(0) != "、":
            hard_ends.append(c.end())
    cuts = (starts, hard_ends)
    kind, hit = None, None
    for name, pattern, need in LABELS:
        if name == "heading" and not first:
            continue
        hit = _own_match(bare, code, name, pattern, need, cuts, False, answered)
        if hit:
            kind = "label"
            break
    if not hit:
        for name, pattern, need in LEFTS:
            if need == "obj" and not OBJ.search(code):
                continue
            if need == "place" and not PLACE.search(code):
                continue
            hit = _own_match(bare, code, name, pattern, need, cuts, True, answered)
            if hit:
                kind = "leftover"
                break
    if not hit:
        return None
    # 「我沒有在本機實測」整句都被句型吃掉，前後沒有別的字，但它是說法，不是標題
    return {"kind": kind, "excused": _has_blocker(code, bare), "heading": _is_heading(shown, item), "span": hit.span()}


def _excerpt(sent: str, span: tuple[int, int]) -> str:
    """At most 240 characters of sent that hold the end of the match, and its start unless a long name keeps them
    apart. span indexes the masked text."""
    if len(sent) <= 240:
        return sent
    kept = [i for i, ch in enumerate(sent) if ch != "*"]  # the masked text has no emphasis marks
    start = max(0, min(max(kept[span[0]] - 80, kept[span[1] - 1] - 200), len(sent) - 240))
    return sent[:240] if start == 0 else "…" + sent[start + 1 : start + 240]


_ASCII_RUN = re.compile(r"[\x21-\x7e]+(?:[\t ]+[\x21-\x7e]+)*")


def _for_log(text: str) -> str:
    """text as the log keeps it: each run of ASCII characters is ***, so no credential in ASCII gets in."""
    return _ASCII_RUN.sub("***", text)


def _excused_lists(lines: list[str]) -> list[bool]:
    """runs[i]: lines[i] is a list item, and from it to the end of its list every item states a blocker: on its own
    lines, or in each item nested under it. A line belongs to the item it is indented under; a line that is
    indented under none, or a change of quote depth, ends the list."""
    own: dict[int, bool] = {}
    child: dict[int, int] = {}  # an item's first nested item
    sibling: dict[int, int] = {}  # the next item of the same list
    last: dict[int, int] = {}  # the newest item nested under an item; -1 stands for the top level
    above: list[tuple[int, int]] = []  # (indent, line) of the items the current line can belong to
    quote = 0
    for i, line in enumerate(lines):
        marks = _LEADING_QUOTE.match(line).group(0)
        if marks.count(">") != quote:
            quote, above = marks.count(">"), []
            last.pop(-1, None)
        text = line[len(marks) :]
        indent = _indent(text)
        while above and above[-1][0] >= indent:
            above.pop()
        parent = above[-1][1] if above else -1
        if _ITEM_MARK.match(text):
            if parent in last:
                sibling[last[parent]] = i
            elif parent >= 0:
                child[parent] = i
            last[parent] = i
            above.append((indent, i))
            own[i] = _has_blocker(*masked(line))
        elif parent >= 0:
            own[parent] = own[parent] or _has_blocker(*masked(line))
        else:
            last.pop(-1, None)
    runs = [False] * (len(lines) + 1)
    for i in reversed(own):
        blocked = own[i] or (i in child and runs[child[i]])
        runs[i] = blocked and (i not in sibling or runs[sibling[i]])
    return runs


def scan(text: str) -> list[dict]:
    """Flagged sentences: [{"kind": label|leftover, "text", "key", "excused"}]."""
    out: list[dict] = []
    index: dict[str, int] = {}  # a sentence's entry in out; a repeat is judged again where it stands
    lines = prose_lines(text or "")
    runs: list[bool] | None = None  # built on the first bare heading, then reused
    for n, line in enumerate(lines):
        nxt = lines[n + 1] if n + 1 < len(lines) else ""
        if _TABLE_ROW.match(line) and _table_rule(nxt):
            continue  # a table's header row names columns, it claims nothing
        parts, item = sentences(line), bool(_LIST_ITEM.match(line))
        for k, sent in enumerate(parts):
            found = classify(sent, k == 0, item)
            if not found:
                continue
            if found.pop("heading") and k == len(parts) - 1:
                # a bare heading speaks through what follows it
                if _NONE_LINE.match(nxt):
                    continue
                if runs is None:
                    runs = _excused_lists(lines)
                if runs[n + 1]:
                    found["excused"] = True
            if sent in index:  # listed once; an occurrence without a blocker makes it unexcused
                if not found["excused"]:
                    out[index[sent]]["excused"] = False
                continue
            index[sent] = len(out)
            # digits, spaces and punctuation do not make a sentence new to an agent that saw it
            key = hashlib.sha256(re.sub(r"[\s\d\W_]+", "", sent).encode("utf-8", "replace")).hexdigest()[:12]
            span = found.pop("span")
            out.append({**found, "text": _excerpt(sent, span), "key": key})
    return out


def _read_regular(path: Path, limit: int) -> str | None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        return os.read(fd, limit).decode("utf-8", "replace")
    except OSError:
        return None
    finally:
        os.close(fd)


def _state_path(d: Path, session: str) -> Path:
    return d / (_SESSION_RE.sub("_", session) + ".json")  # main() cuts the id to 128 characters


def load_state(session: str) -> dict | None:
    """This turn's state; empty when there is none; None when it exists but cannot be used."""
    d = gate_dir()
    if d is None:
        return None
    path = _state_path(d, session)
    if not os.path.lexists(path):
        return {"seen": [], "blocks": 0}
    raw = _read_regular(path, MAX_STATE)
    try:
        st = json.loads(raw) if raw is not None else None
        seen, blocks = st["seen"], st["blocks"]
        if not isinstance(seen, list) or type(blocks) is not int or blocks < 0:
            return None
        return {"seen": [str(k) for k in seen][-MAX_SEEN:], "blocks": blocks}
    except (ValueError, TypeError, KeyError):
        return None


def save_state(session: str, st: dict | None) -> bool:
    """Write this turn's state, or drop it (None). False: not written."""
    d = gate_dir()
    if d is None:
        return False
    path = _state_path(d, session)
    tmp = path.with_name(f".{path.name}.{os.getpid()}")
    try:
        if st is None:
            path.unlink(missing_ok=True)
            return True
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(json.dumps(st))
        os.replace(tmp, path)
        return True
    except OSError:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        return False


def prune(now: float) -> None:
    """Drop state files, and temp files of interrupted writes, untouched for STALE seconds."""
    d = gate_dir()
    if d is None:
        return
    try:
        with os.scandir(d) as it:
            for e in itertools.islice(it, 500):
                state = e.name.endswith(".json") or (e.name.startswith(".") and ".json." in e.name)
                if state and e.is_file(follow_symlinks=False):
                    if now - e.stat(follow_symlinks=False).st_mtime > STALE:
                        os.unlink(e.path)
    except OSError:
        pass


def _rotate(fd: int, path: Path) -> None:
    """Rename the full log open as fd to log.jsonl.1, unless another writer already has."""
    for _ in range(LOCK_TRIES):
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)  # released when fd is closed
            break
        except BlockingIOError:
            time.sleep(LOCK_PAUSE)
        except OSError:
            break  # a filesystem without locks: rename without one
    else:
        return  # another writer is renaming it right now
    try:
        still_here = os.path.samestat(os.fstat(fd), os.lstat(path))
    except OSError:
        still_here = False  # renamed by another writer, and the next file not created yet
    if still_here:
        os.replace(path, path.with_name("log.jsonl.1"))


def audit(rec: dict) -> None:
    """Append one line to the log; a full log is kept as log.jsonl.1 and a new one is started."""
    try:
        d = gate_dir()
        if d is None:
            return
        path = d / "log.jsonl"
        line = (json.dumps(rec, ensure_ascii=False) + "\n").encode("utf-8", "replace")
        for _ in range(2):  # the second pass writes to the file that follows a full one
            fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
            try:
                st = os.fstat(fd)
                if not (stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == os.getuid()):
                    return
                if stat.S_IMODE(st.st_mode) & 0o077:
                    os.fchmod(fd, 0o600)  # the creation mode does not reach a log that already exists
                if st.st_size <= LOG_LIMIT:
                    os.write(fd, line)
                    return
                _rotate(fd, path)
            finally:
                os.close(fd)
    except Exception:  # noqa: BLE001 - the log never decides
        pass


def decide(payload: dict, mode: str, session: str) -> dict:
    """{"action", "items", "more", "excused", "state"}; action: pass | block | would-block | release-* | skip-*."""
    out: dict = {"action": "pass", "items": [], "more": 0, "excused": [], "state": None}
    if payload.get("permission_mode") == "plan":
        return {**out, "action": "skip-plan"}
    if payload.get("background_tasks") or payload.get("session_crons"):
        return {**out, "action": "skip-paused"}
    msg = payload.get("last_assistant_message")
    if not isinstance(msg, str):
        return {**out, "action": "skip-nomessage"}
    found = scan(msg)
    flagged = [f for f in found if not f["excused"]]
    out["excused"] = [f for f in found if f["excused"]]
    out["items"] = flagged[:MAX_ITEMS]
    out["more"] = max(0, len(flagged) - MAX_ITEMS)
    if not flagged:
        return out
    if mode != "block":
        return {**out, "action": "would-block"}
    st: dict | None = {"seen": [], "blocks": 0}
    if payload.get("stop_hook_active"):
        st = load_state(session)
        if st is None:
            return {**out, "action": "release-nostate"}
    shown = set(st["seen"])
    new = [f for f in flagged if f["key"] not in shown]
    if not new:
        return {**out, "action": "release-seen"}
    if st["blocks"] >= _int_env("FINISH_GATE_TOTAL_CAP", TOTAL_CAP):
        return {**out, "action": "release-cap"}
    listed = new[:MAX_ITEMS]
    state = {"seen": (st["seen"] + [f["key"] for f in listed])[-MAX_SEEN:], "blocks": st["blocks"] + 1}
    return {**out, "action": "block", "items": listed, "more": len(new) - len(listed), "state": state}


def read_payload():
    raw = getattr(sys.stdin, "buffer", None)
    text = raw.read().decode("utf-8", "replace") if raw is not None else sys.stdin.read()
    return json.loads(text)


def main() -> int:
    try:
        if (state_dir() / "finish-gate.disabled").exists():
            return 0
        payload = read_payload()
        if not isinstance(payload, dict) or payload.get("hook_event_name") != "Stop":
            return 0
        mode = "block" if os.environ.get("FINISH_GATE_MODE") == "block" else "log"
        session = _CONTROL.sub("", str(payload.get("session_id") or ""))[:128] or "unknown"
        res = decide(payload, mode, session)
        action = res["action"]
        if action == "block":
            if not save_state(session, res["state"]):
                action = "release-nostate"  # a gate that cannot remember its block must not block
        elif not payload.get("stop_hook_active"):
            save_state(session, None)  # a new turn that was not blocked starts clean
        if not payload.get("stop_hook_active"):
            prune(time.time())  # once a turn, also when its first stop blocks
        audit(
            {
                "action": action,
                "mode": mode,
                "session": session,
                "items": [_for_log(f["text"]) for f in res["items"]],
                "more": res["more"],
                "excused": [_for_log(f["text"]) for f in res["excused"][:MAX_ITEMS]],
                "ts": int(time.time()),
            }
        )
        if action == "block":
            items = "".join(f"- {f['text']}\n" for f in res["items"])
            if res["more"]:
                items += f"（另有 {res['more']} 句沒列出）\n"
            sys.stdout.write(json.dumps({"decision": "block", "reason": REASON + items}) + "\n")
    except Exception:  # noqa: BLE001 - 提示型：出錯就放行
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
