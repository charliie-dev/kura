"""收尾把關（Stop，Claude Code）。

最終回覆出現下面兩種句子時，以 decision=block 把句子列回給 agent，一輪最多一次：
- 把自己的說法標成未查證或推論（「我還沒查」「這是推論」「未實測」「沒測過」「測試還沒跑」）；
- 留下這次工作造成、沒收尾的狀態（分支、worktree、暫存檔、log、session、teammate
  「還停在／還留著／還沒刪／還在」）。
agent 接著二選一：用現有工具與授權當場查證或收尾，或在該句寫明卡點與已經試過什麼。

預設只觀察：FINISH_GATE_MODE 不是 block 時只寫 log（action=would-block），不擋。

0. Threat model：防漂移。誠實的 agent 提早結束，本 gate 逼它逐句做一次決定；不防主動規避。
   型別：提示型。判不出來的分支與內部錯誤一律放行（exit 0、無輸出）。

   比對的是句型，不是語意。一句到「。！？」為止，半形的 ! ? 後面接空白或行尾時也算句末；
   分號不斷句，所以「這點還沒驗證；卡點：…」的卡點和命中在同一句。句型裡的間隔以「單位」計：
   連在一起的英數字（一個英文詞、路徑、被遮掉的引號或行內程式碼）算一個單位，其他字一個字
   一個單位，空白不計。認的句型（LABELS、LEFTS）：
   - 我＋否定＋（副詞或介詞片語，最多三個）＋查證類動詞（查證、驗證、確認、實測、測試、查、
     核對、檢查、測過、跑過、看過、讀過…）：「我還沒實際跑過」「我沒有在你的機器上實測」
     「原因我沒有查」。介詞片語是「在／到／從＋最多 12 個單位＋方位詞或環境／機器／官網／
     平台／瀏覽器」或「對照／用＋最多 8 個單位＋文件／測試／資料／工具／指令／腳本」，裡面
     可以有頓號。否定詞和動詞之間不容許別的動詞，所以「我沒有修改測試」「我沒有在這個 PR
     修改測試」「我沒辦法確認」不算。單獨的「跑」「看」後面不能有受詞；「查到／查出／看到」
     是找過而沒有結果，不算；單獨的「讀」不認（刻意沒讀的密鑰不是沒查證）。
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
     （出來）的」「只讀…＋最多 10 個單位＋推論」；「我推測／我的推論／我猜」；行首的
     「推論：」「推論，」、單獨一行的「推論」，或行首的推論並列另一個標記詞（推論與假設）；
     「（推論）」。「推論延遲」「型別推論：」「inference (推論)」「是推論出來的」「不是從…推論的」
     不算。
   - 留尾：還停在＋OBJ、clone 或分支名；還留著／還留在＋OBJ；「還沒切回／切到」後面緊接
     分支（main／master／dev／develop／trunk 後面要是句讀、「但」或「分支」，所以「還沒切到
     dev 環境」不算）；還沒＋刪／清／關／移除＋OBJ；「我沒刪／沒清」＋OBJ（「我沒有刪除任何
     分支」「我沒有清掉你原本的 stash」是範圍說明，不算）；「分支／worktree＋最多 12 個
     單位＋還在」。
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
     main）。完成的說法後面還有「的」就不算（已刪除使用者的情境）；「我還沒確認舊分支是否
     已刪除」這種受詞子句裡的「已…」也不算；
   - 「符合／證實了我的推測」；
   - 命中後面（同一子句、10 個單位內，不跨過「但／不過／可是／然而」）接「：無」（未驗證：無、
     還留著的分支：無）；只有標題而下一行是「無」；兩格的表格列第二格是「無」，而第一格本身就是
     標題（見下面「標題」，標點、空白與數字不算），或是修飾名詞的片語：動詞（刪、清、關、移除、
     切回、留著、跑、執行、驗證、確認、測試、推論等，可帶「過／完／完成／完畢」）緊接「的」，再接
     「項目／事項／部分／地方／內容」、OBJ 或測試類的詞；名詞可以用「與／和／及／或／跟」、頓號、
     逗號或斜線並列，最後可以有冒號；片語裡沒有「是」、逗號、分號或冒號（放行的例子：
     「| 未驗證、未實測： | 無 |」「| 還沒刪的分支和 worktree | 無 |」「| 還沒跑的測試 | 無 |」；
     「| 測試還沒跑 | 無 |」「| 還留著 feat/x 的分支 | 無 |」「| 這是從設定推論的內容 | 無 |」
     是完整的說法，那裡的「無」答的是別欄）。「無」也可以寫成「沒有／none／N/A／0」，後面可以接
     句讀或括號說明（未驗證：無（以上皆已實測））。下一行開頭只認清單、引用、表格、括號與粗體
     記號，「0」後面不能接數字，所以「10. …」「1.0.55 …」「0.5 秒」不是「無」，清單編號「0. …」
     「0) …」也不是；
   - 表格的表頭列：以直線開頭，而且下一行是分隔列（至少一條直線，每一格只有連字號，前後
     可以有冒號）。
   標題＝整句只有標記詞（可用「與／和／及／或／跟」、頓號或斜線並列，例如「推論與未驗證」），
   後面可以加「的」與「項目／事項／部分／地方／內容」。
   已交代卡點（EXCUSE）的句子不擋，記在 log 的 excused 欄。卡點要落在句型命中的範圍之外，
   缺憑證的說法例外：句型吃掉它的「沒有」時，憑證名詞收尾子句、而且是「權限」或接在「的」
   後面，那句照樣算缺（我沒有測試權限、我沒有驗證新 token 的權限）；「我沒有驗證 token」
   「我沒有確認權限設定」仍算沒查。
   算數的說法：
   - 「卡點：」；
   - 對使用者的請求或引述：需要你／要你／由你／請你／請在你／等你／麻煩你／照你的／依你的／
     你說先不／你沒說／你沒要我／你沒有授權（「不需要你」「只要你」「要你的…」不算）；
   - 要登入（「只要登入」「不需要登入」不算）；登入、憑證、金鑰或 token 過期／失效／逾時；
     「屬於＋最多 4 個單位＋認證／憑證／登入」（那屬於認證診斷）；
   - 「被＋最多 10 個單位＋擋／拒絕」（被 hook 擋下、被 sandbox 拒絕；「會被擋」「可能被擋」
     是在講系統行為，「沒有被擋」「沒被擋」「未被擋」是否定，都不算）；
   - 「需要＋最多 8 個單位＋認證／憑證／核可／授權」；「沒有／缺／拿不到＋最多 8 個單位＋
     憑證、權限、金鑰、密碼、帳號、key、token」，名詞後面接「是否／有沒有／能不能／會不會／有無／
     可不可以」時不算：「沒有驗證新的 token 是否生效」是沒查，「沒有驗證新 token 的權限」「沒有
     驗證用的 token」才是缺；名詞後面接「問題」或「的」時它只是修飾語，不算那個名詞（沒有權限
     問題、沒有刪 token 的暫存檔；「沒有驗證新 token 的權限」算的是後面的「權限」）；
   - 「要等下次／合併／發版／部署／排程」，或「要等＋最多 24 個單位＋才／後」（要等 PR 合併
     後再刪；「不要等」「不需要等」不算）。
   只有標題的命中，底下緊接的清單項目每一項都有卡點時也算已交代。同一句出現多次時只列一次，
   其中任何一次沒交代卡點就算沒交代。

   明文不承諾：
   - 不承諾完整語意，只認上面的繁體中文句型；英文回覆或換個說法不會命中，句型相近的其他意思
     （行首的「推論：1 GPU」、「輸入長度沒有驗證。」、轉述別人的「README 說測試還沒跑」、
     講工具行為的「CI 沒有跑 lint」「那個 job 沒跑」）仍可能命中。誤擋的代價是多一次續跑，
     原樣再結束就放行。卡點也只看字面，「沒有去驗證新的 token」是沒查，仍會當成缺 token 放行。
   - 也會攔到「談論」這些說法的文字（轉述別人的話、給 subagent 的交辦、草稿）。同一行內成對的
     引號（「」『』“”‘’""）與行內程式碼（單或雙反引號）、以及程式碼區塊裡的文字不拿來比對；
     程式碼區塊所在的引用或清單項目一結束，後面的文字就照樣比對；區塊仍等自己的收尾圍欄，
     在那之前的圍欄行不開新的區塊。一行的引號字元超過 MAX_QUOTES 時不配對，引號裡的字照比；
     這只影響比對，寫 log 的遮罩看的仍是帶引號的原文。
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
   | Append-only | <state>/finish-gate/log.jsonl：Stop 事件的判定各一行，含列出與被放過的句子（認得出的
   |             | 憑證已遮掉） |
   | Human-controlled | plugin 啟用設定、<state>/finish-gate.disabled、env FINISH_GATE_MODE、
   |                  | env FINISH_GATE_TOTAL_CAP（0 等於不擋） |
   狀態：<state>/finish-gate/<session>.json（本輪列過的句子鍵與擋的次數）。新一輪沒被擋就刪除，
   超過 STALE 秒沒動的狀態檔與寫到一半的暫存檔，由之後每一輪的第一次結束清掉（不論那次有沒有
   擋）。只觀察模式不存狀態，同一輪每次結束都各記一行 would-block。
   log 只寫自己擁有的一般檔：不跟 symlink、不寫有其他 hard link 的檔、遇到 FIFO 不等；已經存在
   而權限寬於 0600 的 log 先收緊再寫。超過 LOG_LIMIT 時把它改名成 log.jsonl.1（只留這一代，
   原有的 log.jsonl.1 被取代）再從新檔寫起。
   改名前先鎖住這個滿的檔，再確認它還在原位，所以兩個 session 同時遇到滿檔時只會改名一次；
   檔案系統不支援鎖時不上鎖直接改名，這時仍可能各改名一次。鎖等不到就這一行不寫：寫一行
   最多兩輪，每輪試 LOCK_TRIES 次、每次隔 LOCK_PAUSE 秒，合計約 1 秒。寫入時檔案還沒超過
   LOG_LIMIT 才寫，所以每個檔最多是 LOG_LIMIT 加上最後寫進去的幾行（同時結束的 session 各
   一行），兩個檔合計約 LOG_LIMIT 的兩倍。回覆與 session id 裡的控制字元、雙向文字、行分隔
   符號在比對與記錄之前就去掉，所以不會進到列回給 agent 的句子與 log。
   寫進 log 的句子先遮掉認得出的憑證。遮罩對原文的整行做，在斷句與截成 240 字之前，所以一個
   值被斷句或截斷切開時，log 不會留下其中一段（那一句只剩 ***，前面的名稱在另一句）。認得的寫法
   涵蓋 agent-guard 的 mask_secrets：網址裡的帳密、Bearer／Basic／Digest 後面的值、名稱含
   token、password、secret、api_key 等字的 key=value 或 key: value（名稱可加粗或加引號）、
   --password x、["--token", "x"]、-u user:pass，以及 ghp_、github_pat_、sk-、xoxb-、AKIA
   這類前綴的金鑰。值只認 ASCII，加了引號可含空白，但引號要在 200 字內收尾。Authorization 與
   Cookie（含 Set-Cookie）這類標頭的值不解析格式，從分隔符號遮到下一個非 ASCII 字元或行尾，同
   一段裡標頭後面的英文（例如 curl 指令的網址）也一起遮掉。別的寫法照原文寫入。列回給 agent
   的句子不遮，那是它剛寫在回覆裡的字。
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
   OBJ 與分支名看整句、測試類的詞看「跑／執行」後面的受詞，兩者都含行內程式碼，因為路徑、
   分支名與指令常寫在裡面；句型與卡點看遮掉引號與行內程式碼後的句子（遮掉的字仍佔位置，
   所以寫成行內程式碼的受詞還是受詞）。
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
MAX_QUOTES = 200  # 一行的引號字元超過這個數就不做引號配對（避免平方時間）；寫 log 的遮罩不受影響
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
# (句型, 樣式, 還要有什麼)：test＝命中那一段有測試類的詞
LABELS = [
    ("first", re.compile(r"我" + _SUBJ_ADV + r"{0,3}" + _NOT + _MOD + r"{0,3}" + _VERB), None),
    (
        "this",
        re.compile(
            r"(?:這點|這一點|這部分|這項|這件事|這段|以上|上述|以下|其餘)" + _gap(0, 6) + _NOT + _MOD + r"{0,3}"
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
            r"(?:分支|(?<![A-Za-z])(?:branch(?:es)?|worktrees?))(?!保護|策略|規則|名稱)" + _gap(0, 12, r"。；;，,")
            + r"還在(?!開發|跑|執行|進行|使用|用|等|審)",
            re.I,
        ),
        None,
    ),
]
_OBJ = (
    r"分支|暫存|日誌|背景工作|背景程式|容器|測試訊息|測試資料|測試檔|/tmp"
    r"|(?<![A-Za-z])(?:branch(?:es)?|worktrees?|stash|logs?|sessions?|panes?|teammates?|subagents?|containers?)"
    r"(?![A-Za-z])"
)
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
_CRED = r"(?:憑證|權限|金鑰|密碼|帳號|[A-Za-z0-9_.\-/]*(?:key|token)s?(?![A-Za-z]))"
# 缺憑證。名詞後面接問句是沒查（沒有驗證新的 token 是否生效）；接「問題」或「的」時名詞只是修飾語
# （沒有權限問題、沒有刪 token 的暫存檔），「沒有驗證新 token 的權限」靠後面的「權限」算
_LACK = (
    r"(?:沒有|缺|拿不到)" + _gap(0, 8, r"，,。；;") + _CRED
    + r"(?!\s*(?:是否|有沒有|能不能|會不會|有無|可不可以|問題|的))"
)
# 句型吃掉「沒有」時，只認名詞收尾子句、而且是「權限」或接在「的」後面的缺憑證說法：
# 「我沒有測試權限」「我沒有驗證新 token 的權限」是缺；「我沒有驗證 token」「我沒有確認權限設定」是沒查
LACK_WHOLE = re.compile(
    r"(?:沒有|缺|拿不到)" + _gap(0, 8, r"，,。；;") + r"(?:權限|的\s*" + _CRED + r")" + _END, re.IGNORECASE
)
# 同一句已經交代卡點：不擋。只收指向使用者或外部事件的說法，主題詞（登入流程、憑證更新）不算。
EXCUSE = re.compile(
    r"卡點[:：]"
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
_DONE = re.compile(r"已(?:經)?(?:切回|" + _DEL + r"|驗證|查證|確認|實測)|(?:驗證|查證|確認|實測)過了|補做了")
_CONFIRMED = re.compile(r"(?:符合|證實了?|印證了?|(?<!例)如|和|跟|與)\s*$")
_NONE = r"(?:目前|現在|暫時)?(?:無|沒有|none|n/?a|0(?![.．]?\d)(?![.)．）]\s))"  # 0.5、10.0.0.5、清單編號 0. 不是「無」
_NONE_END = r"(?=[\s*|｜]*(?:$|[。.，,；;：:）)（(]))"  # 「無」後面只能是句讀或括號說明
# 未驗證的項目：無。中間的字不能開始一個轉折詞：「還沒驗證但已知問題：無」的「無」答的是別的事
_NONE_AFTER = re.compile(
    r"(?:\s*(?!但|不過|可是|然而)" + _unit(_D) + r"){0,10}?\s*[:：]\s*" + _NONE + _NONE_END, re.I
)
_NONE_CELL = re.compile(_NONE + r"[。.]?", re.I)
_NONE_LINE = re.compile(
    r"^[\s>]*(?:(?:[-*+]|\d+[.)])\s+)?(?:[*|｜（(]\s*)*" + _NONE + _NONE_END, re.I
)  # 開頭只能是引用、清單、表格、括號與粗體記號；相鄰的重複不會吃同一段空白
_LETTERS = re.compile(r"[\W\d_]+")
# 標題：整句只有並列的標記詞，後面可以加「的」與一個泛稱
_HEADING = re.compile(r"(?:[" + _AND + r"]?" + _LW + r")*的?(?:項目|事項|部分|地方|內容)?")
_LIST_ITEM = re.compile(r"^\s*(?:>\s*)*(?:[-*+]|\d+[.)])\s+")
_TABLE_ROW = re.compile(r"^\s*(?:>\s*)*\|")
_RULE_CELL = re.compile(r":?-+:?")
_QUOTE_CHARS = "「『“‘\"`"
_NO_QUOTES = {ord(c): " " for c in _QUOTE_CHARS}
QUOTED = re.compile(r"「[^」\n]*」|『[^』\n]*』|“[^”\n]*”|‘[^’\n]*’|\"[^\"\n]*\"|``(?:[^`\n]|`(?!`))*``|`[^`\n]*`")
# 一句＝到「。！？」或後面接空白、行尾的半形 ! ? 為止；分號不斷句。成對的引號與行內程式碼
# 整段算在句子裡，裡面的標點不斷句。斷句只決定比對的範圍：寫 log 的遮罩在斷句之前、對整行做
# （見 _logged），一個值被斷成兩句也不會漏出來。
_SENT = re.compile(
    r"(?:「[^」\n]*」|『[^』\n]*』|“[^”\n]*”|‘[^’\n]*’|\"[^\"\n]*\"|``(?:[^`\n]|`(?!`))*``|`[^`\n]*`"
    r"|[^。！？!?]|[!?](?!\s|$))+(?:[。！？]|[!?](?=\s|$))?"
)
# 圍欄：前面可有引用符號與清單符號；反引號圍欄的說明文字裡不能再有反引號。
_FENCE = re.compile(r"^(?:\s*>)*\s*(?:(?:[-*+]|\d+[.)])\s+)?(?:(`{3,})([^`]*)|(~{3,})(.*))$")
_QUOTE_MARKS = re.compile(r"(?:\s*>)*")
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


# mark character, mark length, quote depth, list item indent, and whether it still hides its lines
Fence = tuple[str, int, int, int, bool]


def _fence_step(fence: Fence | None, line: str) -> tuple[Fence | None, bool]:
    """The fence state after line, and whether line itself is a fence line, which is never prose.

    A fence stops hiding lines when the quote or list item it opened in ends: on a line with fewer
    quote marks, or, for a fence on a list item's first line, on a non-blank line indented less
    than the item. It still waits for its own closer, and until then a fence line opens nothing,
    so every line it does not hide is one that a fence ended only by its closer hid too."""
    q = _QUOTE_MARKS.match(line)
    depth = q.group(0).count(">")
    m = _FENCE.match(line)
    mark, info = ((m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))) if m else ("", "")
    if fence is not None:
        if m and mark[0] == fence[0] and len(mark) >= fence[1] and not info.strip():
            return None, True
        if fence[4]:
            rest = line[q.end() :]
            shallower = fence[3] and rest.strip() and len(rest) - len(rest.lstrip()) < fence[3]
            if depth >= fence[2] and not shallower:
                return fence, False
        return (*fence[:4], False), bool(m)
    if m:
        item = _ITEM_MARK.match(line, q.end())
        return (mark[0], len(mark), depth, item.end() - q.end() if item else 0, True), True
    return None, False


def prose_lines(text: str) -> tuple[list[str], list[str]]:
    """Non-empty lines outside fenced code among the whole lines of the last MAX_TEXT characters, cut to MAX_LINE.

    (lines, written): the patterns read lines; written[i] is lines[i] as the reply has it, of the same
    length. They differ only for a line that lost its quote characters, and the log is cut from written."""
    out: list[str] = []
    written: list[str] = []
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
        if fenced or (fence is not None and fence[4]) or not line.strip():
            continue
        written.append(line)
        if sum(line.count(c) for c in _QUOTE_CHARS) > MAX_QUOTES:
            line = line.translate(_NO_QUOTES)  # too many to pair in linear time: read as plain words
        out.append(line)
    return out, written


def sentence_spans(line: str) -> list[tuple[int, int]]:
    """(start, end) of each sentence of line; a quoted span stays whole even with sentence punctuation inside."""
    out = []
    for m in _SENT.finditer(line):
        text = m.group(0)
        start, end = m.end() - len(text.lstrip()), m.start() + len(text.rstrip())
        if start < end:
            out.append((start, end))
    return out


def masked(sent: str) -> tuple[str, str]:
    """(plain, bare): emphasis marks removed; in bare, quoted spans and inline code are MASK, same length."""
    plain = sent.replace("*", "")
    return plain, QUOTED.sub(lambda m: MASK * len(m.group(0)), plain)


def _table_rule(line: str) -> bool:
    """A table's delimiter row: at least one pipe, and nothing but cells of dashes with optional colons."""
    row = line.lstrip("> \t").strip()
    return "|" in row and all(_RULE_CELL.fullmatch(cell.strip()) for cell in row.strip("|").split("|"))


def _done_after(after: str, left: bool) -> bool:
    """A completion later in the clause of the thing the match only describes (還留著的 worktree 已刪)."""
    for d in _DONE.finditer(after):
        if "的" in after[d.end() :]:
            continue  # 已刪除使用者的情境: the completion itself only describes a noun
        if "的" in after[: d.start()] if left else after.startswith("的"):
            return True
    return False


def _own_match(bare: str, plain: str, name: str, pattern: re.Pattern, need, cuts, left: bool):
    """First match that is the agent's own open claim: not negated, not "none", not done, not a back-reference."""
    starts, hard_ends = cuts
    for m in itertools.islice(pattern.finditer(bare), MAX_MATCHES):
        if need == "test" and not TEST.search(plain, m.start("obj"), m.end("obj")):
            continue
        i = bisect.bisect_right(hard_ends, m.start())
        j = bisect.bisect_left(starts, m.end())
        lead = bare[max(hard_ends[i - 1] if i else 0, m.start() - SPAN) : m.start()]
        after = bare[m.end() : min(starts[j] if j < len(starts) else len(bare), m.end() + SPAN)]
        if _NEG_ADJ.search(lead) or _NONE_AFTER.match(bare, m.end()) or _done_after(after, left):
            continue
        if after.startswith("的") and _SAID.search(lead):
            continue
        if name == "guess" and _CONFIRMED.search(lead):
            continue
        if left and _NEG_LEAD.search(lead):
            continue
        if need == "switch" and not SWITCH_TO.match(plain, m.end()):
            continue
        return m
    return None


_SEP = _AND + r"、,，/／"  # 並列用的連接字與記號
_NOUN = r"(?:項目|事項|部分|地方|內容|" + _OBJ + r"|" + TEST.pattern + r")"
_VERB_END = (
    r"(?:刪除?|刪掉|清(?:掉|理|除)?|關(?:閉|掉)?|移除|切回|切到|留著|留有|收尾"
    r"|跑|執行|驗證|查證|實測|確認|測試|核對|核實|檢查|試|測|看|讀|查|推論|推測|推斷)(?:過|完成|完畢|完)?"
)
# 修飾名詞的片語：動詞緊接「的」再接並列的名詞。「還留著 feat/x 的分支」的「的」在受詞裡，
# 「這是從設定推論的內容」是判斷句，兩者都是完整的說法
_CELL_PHRASE = re.compile(
    r"[^，,；;：:。是]*" + _VERB_END + r"的" + _NOUN + r"(?:[" + _SEP + r"]?" + _NOUN + r")*[:：]?", re.I
)


def _names_a_column(cell: str) -> bool:
    """The cell names what the none answers: label words alone, as a heading, or a 的 noun phrase."""
    return bool(
        _HEADING.fullmatch(_LETTERS.sub("", cell.replace(MASK, "x")))
        or _CELL_PHRASE.fullmatch(re.sub(r"[\s*_`]+", "", cell))
    )


def classify(sent: str, first: bool) -> dict | None:
    """{"kind", "excused", "heading"} when the sentence is an unverified label or a leftover, else None."""
    plain, bare = masked(sent)
    cells = [c.strip() for c in re.split(r"[|｜]", bare)]
    # 外側的直線前後是空字串；中間的空格是一欄，「| 未驗證 | | 無 |」是三欄
    cells = cells[1:] if cells and not cells[0] else cells
    cells = cells[:-1] if cells and not cells[-1] else cells
    # 「| 未驗證 | 無 |」答的是第一格；第一格是完整的說法時（| 測試還沒跑 | 無 |），「無」答的是另一欄
    if len(cells) == 2 and _NONE_CELL.fullmatch(cells[1]) and _names_a_column(cells[0]):
        return None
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
        hit = _own_match(bare, plain, name, pattern, need, cuts, False)
        if hit:
            kind = "label"
            break
    if not hit:
        for name, pattern, need in LEFTS:
            if need == "obj" and not OBJ.search(plain):
                continue
            if need == "place" and not PLACE.search(plain):
                continue
            hit = _own_match(bare, plain, name, pattern, need, cuts, True)
            if hit:
                kind = "leftover"
                break
    if not hit:
        return None
    # a blocker has to stand outside the words that made the sentence match, except a missing
    # permission whose 沒有 a claim pattern takes, as in 我沒有測試權限 (LACK_WHOLE)
    rest = list(bare)
    for _, pattern, _ in LABELS + LEFTS:
        for m in itertools.islice(pattern.finditer(bare), MAX_MATCHES):
            rest[m.start() : m.end()] = " " * (m.end() - m.start())
    for m in itertools.islice(LACK_WHOLE.finditer(bare), MAX_MATCHES):
        rest[m.start() : m.end()] = bare[m.start() : m.end()]
    # 「我沒有在本機實測」整句都被句型吃掉，前後沒有別的字，但它是說法，不是標題
    heading = bool(_HEADING.fullmatch(_LETTERS.sub("", bare.replace(MASK, "x"))))
    return {"kind": kind, "excused": bool(EXCUSE.search("".join(rest))), "heading": heading, "at": hit.start()}


# 改寫自 agent-guard 的 mask_secrets：plugin 各自安裝，不能跨 plugin import。中文句子裡值後面
# 常直接接中文字或全形標點，所以值只取 ASCII。\b 與 {0,40} 讓一長串英數不在每個字元重試，
# 比對維持線性。
_SECRET_KEY = (
    r"(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key"
    r"|credential|authorization|auth(?!or)|cookie|session[_-]?id)"
)
_NOT_ASCII = r"\x00-\x20\x7f-\U0010ffff"  # 放進 [^…]：空白、控制字元與非 ASCII 字元
_NOT_TEXT = r"\x00-\x1f\x7f-\U0010ffff"  # 同上但留下空白：引號裡的值可含空白
_ASCII_RUN = r"[^" + _NOT_ASCII + r"'\"`,;&|)}]+"
# 引號裡的值要在 200 字內收尾而且只有 ASCII；沒收尾的引號只遮後面那串 ASCII。所以寫成行內程式碼
# 的 `password:` 之後，收尾的反引號不會被當成值的開頭，把句子遮到句末。
_VALUE = (
    r"(?:\"(?:\\.|[^\"\\" + _NOT_TEXT + r"]){0,200}\"|'(?:\\.|[^'\\" + _NOT_TEXT + r"]){0,200}'"
    r"|`[^`" + _NOT_TEXT + r"]{0,200}`|[\"'`]?" + _ASCII_RUN + ")"
)
# 名稱與等號、冒號之間可有粗體、行內程式碼或引號的標記（**password**: x、"token": x）。冒號後面
# 的標記組至少要有一個記號：兩段可空的空白緊鄰時，一長串空白會讓比對回溯成平方時間。
_KEY_END = r"[*_`'\"]{0,3}\s*[=:：]\s*(?:[*_]{1,3}\s*)?"
# 遮掉的字元先各換成一個它，寫 log 時才把連續的一段換成 ***。一個字元換一個，遮完的行和原來
# 一樣長，句子的位置照舊。每條規則讀的都是原文，不是別條規則遮過的結果，所以沒有哪一條會停在
# 別條遮掉的地方（Cookie: r=https://a:b@x; sid=… 的網址帳密不會截斷標頭規則），規則的順序也不影響結果。
_HIDDEN = "\ue000"
_HIDDEN_RUN = re.compile(_HIDDEN + "+")
# 一個值的尾端可以是同一條規則的另一個名稱，它的分隔符號在這個值後面（password: token：y 的
# token、secret=xauth：y 的 auth）。所以命中之後，從值的尾端往回這麼多字元再找一次。更前面的名稱
# 不必重找：它的分隔符號落在這個值裡，值不會超出已經遮掉的範圍。202 是加了引號的值連同兩個引號的
# 長度上限；沒加引號時，名稱到值的尾端不超過 100 字。
_RESCAN = 202
# 每條規則的第 1 組是留下的開頭（名稱與分隔符號），其餘比對到的字都遮掉
_SECRETS = (
    re.compile(r"\b(\w+://)[^" + _NOT_ASCII + r"/:@'\"]+(?::[^" + _NOT_ASCII + r"/@'\"]*)?(?=@)", re.ASCII),
    # 標頭（Authorization、Cookie、Set-Cookie）的值不解析格式：Digest 的參數、多組 cookie 與加了引號的值
    # 都有空白、逗號、分號或引號。從分隔符號遮到下一個非 ASCII 字元或行尾前最後一個看得見的字，同一段裡
    # 標頭後面的字（例如 curl 的網址）也一起遮掉。
    re.compile(
        r"((?:authorization|cookie)[\w-]{0,40}[*_`'\"]{0,3}\s*[=:：][\t ]*)[\x21-\x7e](?:[\t\x20-\x7e]*[\x21-\x7e])?",
        re.ASCII | re.I,
    ),
    re.compile(r"\b((?:Bearer|Basic|Digest)\s+)[\w.~+/-]+=*", re.ASCII),
    re.compile(r"(" + _SECRET_KEY + r"[\w-]{0,40}" + _KEY_END + ")" + _VALUE, re.ASCII | re.I),
    # --password x
    re.compile(r"((?<![\w-])--[\w-]{0,40}?" + _SECRET_KEY + r"[\w-]{0,40}\s+)(?!-)" + _VALUE, re.ASCII | re.I),
    # ["--token", "x"]
    re.compile(r"(([\"'])--?[\w-]{0,40}?" + _SECRET_KEY + r"[\w-]{0,40}\2\s*,\s*)" + _VALUE, re.ASCII | re.I),
    # curl -u user:pass、--user 'user:pass'
    re.compile(
        r"((?<![\w-])(?:-u\s*|--user[=\s]+)(?:([\"'])[^:\"']+|[^" + _NOT_ASCII + r":\"']+):)"
        r"(?(2)[^\"']*|[^" + _NOT_ASCII + r"\"'`]+)",
        re.ASCII,
    ),
    re.compile(
        r"\b()(?:(?:sk|pk|gh[pousr]|xox[abprs])[-_][\w-]{16,}|github_pat_\w{16,}|AKIA[0-9A-Z]{16}\b)", re.ASCII
    ),
)


def _hide_secrets(text: str) -> str:
    """text with each character of a recognised credential replaced by _HIDDEN: the length does not change.

    Every rule reads text as written, and the result hides what any rule matched."""
    out = list(text)
    for pattern in _SECRETS:
        pos = 0
        while (m := pattern.search(text, pos)) is not None:
            out[m.end(1) : m.end()] = _HIDDEN * (m.end() - m.end(1))
            pos = max(m.end(1), m.end() - _RESCAN, m.start() + 1)  # a key at the end of this value
    return "".join(out)


def _index(sent: str, at: int) -> int:
    """The index in sent of index at of its masked text, which has no emphasis marks."""
    i, kept = 0, 0
    for i, ch in enumerate(sent):
        if ch != "*":
            if kept == at:
                break
            kept += 1
    return i


def _cut(sent: str, i: int) -> str:
    """At most 240 characters of sent that hold index i."""
    if len(sent) <= 240:
        return sent
    start = max(0, min(i - 80, len(sent) - 240))
    return sent[:240] if start == 0 else "…" + sent[start + 1 : start + 240]


def _excerpt(sent: str, at: int) -> str:
    """At most 240 characters of sent that hold the match starting at index at of the masked text."""
    return sent if len(sent) <= 240 else _cut(sent, _index(sent, at))


def _logged(line: str, span: tuple[int, int], at: int) -> str:
    """The sentence at span of line as the log keeps it, cut like _excerpt.

    Credentials are hidden in the whole line first. So a value that the sentence split or the
    240-character cut divides does not leave a part in the log."""
    i = _index(line[span[0] : span[1]], at)
    hidden = _hide_secrets(line)[span[0] : span[1]]
    return _cut(_HIDDEN_RUN.sub("***", hidden), len(_HIDDEN_RUN.sub("***", hidden[:i])))


def _excused_runs(lines: list[str]) -> list[bool]:
    """runs[i]: lines[i:] starts with list items, and every item of that run states a blocker."""
    runs = [False] * (len(lines) + 1)
    below: bool | None = None  # the run that starts on the next line: None when there is none
    for i in range(len(lines) - 1, -1, -1):
        if not _LIST_ITEM.match(lines[i]):
            below = None
        elif not EXCUSE.search(masked(lines[i])[1]):
            below = False
        elif below is None:
            below = True
        runs[i] = below is True
    return runs


def scan(text: str) -> list[dict]:
    """Flagged sentences: [{"kind": label|leftover, "text", "key", "excused", "line", "span", "at"}].

    text is the sentence for the agent; line[span[0]:span[1]] is the same sentence as the reply has it."""
    out: list[dict] = []
    index: dict[str, int] = {}  # a sentence's entry in out; a repeat is judged again where it stands
    lines, written = prose_lines(text or "")
    runs: list[bool] | None = None  # built on the first bare heading, then reused
    for n, line in enumerate(lines):
        nxt = lines[n + 1] if n + 1 < len(lines) else ""
        if _TABLE_ROW.match(line) and _table_rule(nxt):
            continue  # a table's header row names columns, it claims nothing
        parts = sentence_spans(line)
        for k, span in enumerate(parts):
            sent = line[span[0] : span[1]]
            found = classify(sent, k == 0)
            if not found:
                continue
            if found.pop("heading") and k == len(parts) - 1:
                # a bare heading speaks through what follows it
                if _NONE_LINE.match(nxt):
                    continue
                if runs is None:
                    runs = _excused_runs(lines)
                if runs[n + 1]:
                    found["excused"] = True
            if sent in index:  # listed once; an occurrence without a blocker makes it unexcused
                if not found["excused"]:
                    out[index[sent]]["excused"] = False
                continue
            index[sent] = len(out)
            # digits, spaces and punctuation do not make a sentence new to an agent that saw it
            key = hashlib.sha256(re.sub(r"[\s\d\W_]+", "", sent).encode("utf-8", "replace")).hexdigest()[:12]
            at = found.pop("at")
            out.append({**found, "text": _excerpt(sent, at), "key": key, "line": written[n], "span": span, "at": at})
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
    if mode != "block":
        return {**out, "action": "would-block"}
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
                "items": [_logged(f["line"], f["span"], f["at"]) for f in res["items"]],
                "more": res["more"],
                "excused": [_logged(f["line"], f["span"], f["at"]) for f in res["excused"][:MAX_ITEMS]],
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
