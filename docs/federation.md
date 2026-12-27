# 信任聯盟（OpenID Federation）

性質：現行。怎麼加入或建立聯盟、讓成員互相支援功能、更換金鑰，以及規格的選用功能。介面與理由見 [DESIGN.md](DESIGN.md) 4.1、4.2；哪些部分還沒在實際部署驗證見 [STATUS.md](STATUS.md)；一般功能的設定見 [configuration.md](configuration.md)。

| 想做的事 | 看哪裡 |
|---|---|
| 決定要不要用聯盟、該當哪種角色 | [1. 角色與用途](#1-角色與用途) |
| 把一台服務端加入別人或自己的聯盟 | [2. 加入聯盟](#2-加入聯盟當下級) |
| 自己當 Trust Anchor，登錄其他服務端 | [3. 建立聯盟](#3-建立聯盟當上級) |
| 讓錢包信任聯盟 | [4. 錢包端](#4-錢包端) |
| 讓小主機把跑不動的功能交給另一台 | [5. 聯盟內轉送功能](#5-聯盟內轉送功能) |
| 更換金鑰，或金鑰外洩 | [6. 更換聯盟金鑰](#6-更換聯盟金鑰) |
| 照著做的完整例子 | [7. 範例](#7-範例) |
| Trust Mark、resolve、歷史金鑰、端點用戶端驗證 | [8. 選用功能](#8-選用功能) |

## 1. 角色與用途

聯盟讓錢包只要信任一個 Trust Anchor（根錨點），就能確認它底下的每一台服務端，不必逐台比對指紋；網頁查驗端 `/verify` 的請求也因此顯示為可信的查驗方。成員之間還可以替彼此回應功能（第 5 節）。

只有一台服務端、也不打算增加時不需要聯盟：錢包比對一次根憑證指紋，或用「分享設定」把指紋一起交給別人即可。

| 角色 | 設定 | 說明 |
|---|---|---|
| Trust Anchor | 有 `DIW_FEDERATION_SUBORDINATES_FILE`，沒有 `DIW_FEDERATION_AUTHORITY_HINTS` | 錢包釘選它的 Entity Identifier（網址）與公鑰，所以這兩樣從一開始就要固定 |
| 中間實體（Intermediate） | 兩者都有 | 上級登錄它，它再登錄自己的下級 |
| 下級 | 只有 `DIW_FEDERATION_AUTHORITY_HINTS` | 一般的服務端 |

三種角色都要在 `DIW_FEATURES` 加 `federation`。`DIW_FEDERATION_ENTITY_ID` 預設等於 `DIW_PUBLIC_URL`，請維持相同，錢包才找得到。

聯盟只決定錢包信不信任某台服務端，與 Play Integrity、OPRF 等功能誰能使用無關；要讓不在聯盟裡的錢包使用 Play Integrity，見 [configuration.md](configuration.md#給其他人的錢包使用)。

## 2. 加入聯盟（當下級）

1. 產生聯盟金鑰。自架主機在 `DIW_FEATURES` 加 `federation` 後，第一次啟動會自動產生 `data_dir/federation.pem`；不保存磁碟的平台以 `diw-server keygen <檔案> <對外網址> federation` 產生，內容放進 `DIW_FEDERATION_KEY_PEM`。
2. `DIW_FEDERATION_AUTHORITY_HINTS` 設為上級的 Entity Identifier。
3. 執行 `diw-server federation-jwks`，把印出的公鑰與指紋交給上級登錄（第 3 節）。

## 3. 建立聯盟（當上級）

1. 準備下級檔案並以 `DIW_FEDERATION_SUBORDINATES_FILE` 指定，一開始可以是 `{"subordinates":[]}`。之後修改不必重啟。
2. 登錄下級：`diw-server federation-enroll <下級的 entity id>` 會讀取並檢查它的 Entity Configuration，印出要加進 `subordinates` 陣列的項目。加入前請和下級的業者比對金鑰指紋。

   ```json
   {"subordinates": [
     {"entity_id": "https://run.example.org", "jwks": {"keys": ["..."]}, "entity_types": ["diw_wallet_server", "openid_credential_verifier"], "intermediate": false}
   ]}
   ```
3. 需要時加上 `constraints` 限制下級，例如 `{"max_path_length":0,"allowed_entity_types":["diw_wallet_server","openid_credential_verifier"]}`。`allowed_entity_types` 要含 `openid_credential_verifier`，否則錢包不會經聯盟信任下級的網頁查驗端。
4. 備份聯盟金鑰與下級檔案。Trust Anchor 的金鑰遺失時，每個錢包都要重新加入錨點。

## 4. 錢包端

- **加入服務端時**：確認視窗會一併列出它所屬聯盟的 Trust Anchor 與金鑰指紋，預設勾選，確認後同時信任聯盟。
- **直接加入 Trust Anchor**：在錢包「設定 > 信任 > 自訂信任」的「OpenID Federation 信任錨點」輸入網址，與 `diw-server federation-enroll <Trust Anchor>` 印出的指紋比對後加入。
- **信任之後**：再加入同一聯盟的服務端時，錢包沿信任鏈確認簽章根憑證指紋與網頁查驗端 DID，相符就不必逐字比對，不符就拒絕。
- **網頁查驗端**：同時啟用 `verifier` 時，它的金鑰會自動經聯盟公布，錢包收到這台的請求時據此判斷並顯示 `DIW_VERIFIER_NAME`，不需要另外設定。頁面的「查驗端識別」另有 `openid_federation`，只有支援聯盟且信任該錨點的錢包能接受，所以不是預設。

## 5. 聯盟內轉送功能

成員可以把自己沒有的功能交給其他成員回應，錢包不必改設定。

| 可以轉送 | 不轉送 |
|---|---|
| `play-integrity`、`oprf`、`zkpassport`（證明工作）、`bonds-age`（年齡查驗）、`zk-verify`（替網頁查驗端驗算零知識證明） | 中繼、zkTLS、網頁查驗端、轉送信箱、行動自然人憑證：綁定這台服務端的金鑰、連線或帳號 |

兩邊各設一個清單：

- 收到錢包請求的一台：`DIW_FEDERATION_FORWARD=<要交出去的功能>`。錢包用的權杖仍設在這台，核對後才轉送。
- 替別人回應的一台：`DIW_FEDERATION_SHARE=<願意替成員回應的功能>`，並在 `DIW_FEATURES` 啟用它們。成員的請求以聯盟簽章授權，不用權杖，所以它的 `DIW_ZKPASSPORT_TOKEN_SHA256` 可以設成只有自己知道的權杖。

轉送經過的成員看得到請求與結果（zkPassport 證明工作包含 SOD 與 DG1；`zk-verify` 只有證明、公開輸入與驗證金鑰），看不到錢包的位址。只和自己信任的服務端組成聯盟。

### 5.1 網頁查驗端的零知識證明（`zk-verify`）

讓只有相容版原生程式庫的小主機，也能在網頁查驗端查驗零知識證明：

- 小主機：`DIW_FEATURES` 含 `verifier,federation`，設 `DIW_VERIFIER_ZK=true`，`DIW_FEDERATION_FORWARD` 加上 `zk-verify`。證明以外的項目都由它自己檢查。
- 另一台：`DIW_FEDERATION_SHARE` 加上 `zk-verify`，需要完整版原生程式庫（`diw-server native-check` 顯示含 `noir_ultrahonk`），不必開 `verifier`。
- 查驗方在頁面選擇每次詢問（預設）、直接轉交或停用；詢問時會列出送出的內容與風險。
- 要由成員查驗年齡證明時，另一台還要有 `bonds-age` 與 `DIW_BONDS_AGE_VERIFY=true`，兩邊的清單都含 `bonds-age`，小主機自己不開 `bonds-age`。

### 5.2 交給誰、失敗時怎麼辦

- **順序**（`DIW_FEDERATION_FORWARD_ORDER`）：`local`（預設）時本機有的功能由本機回應，本機沒有、失敗或滿載才交給聯盟。`federation` 時 Play Integrity 與 OPRF 先由錨點分配，可能分給錨點自己、分享該功能的下級，或指派提出請求的成員自行回應（結果不經過錨點）。
- **負載**：有兩台以上分享同一功能時，新的請求交給最空的一台，滿載就換下一台。各台的上限是它自己的 `DIW_ZKPASSPORT_QUEUE`、`DIW_BONDS_AGE_MAX_SESSIONS`、`DIW_PLAY_INTEGRITY_TOTAL`、`DIW_OPRF_TOTAL`。全部滿載時錢包收到「忙碌」；同一個錢包超過每位址上限時不會換台。負載只有成員看得到，分配結果記在 log（`diw.server.federation`）。
- **替代錨點**：`DIW_FEDERATION_FORWARD_ANCHORS` 依序列出多個上級，前一個連不上就換下一個；每個錨點都要登錄這台服務端。
- **暫時自行回應**：所有成員都沒回應、而本機也設定了同一個功能時，由本機回應，否則回 503。OPRF 要放同一把 `DIW_OPRF_KEY`，否則加鹽識別碼會和其他成員不同。
- **查看能力**：`/info` 的 `federation.capabilities` 列出本機功能、錢包經這台可用的功能與每個成員提供的功能。

成員之間的請求與回應都以聯盟金鑰簽署並逐一驗證，格式見 [DESIGN.md](DESIGN.md) 4.2。

## 6. 更換聯盟金鑰

按步驟更換時，錢包不必重新加入錨點：

1. 以 `diw-server keygen <新檔案> <對外網址> federation` 產生新金鑰，`DIW_FEDERATION_ADDITIONAL_KEY_FILE` 指向它（不保存磁碟的平台用 `DIW_FEDERATION_ADDITIONAL_KEY_PEM`），重新啟動。這時仍以舊金鑰簽署，但兩把都公布。
2. 這台有上級時，請上級重新執行 `federation-enroll`，以印出的兩把金鑰取代下級檔案中的 `jwks`。
3. 等新金鑰傳到：
   - 這台是下級：等上級聲明的效期過去（`DIW_FEDERATION_LIFETIME_HOURS`，預設 24 小時）。
   - 這台是 Trust Anchor：錢包開啟時每天檢查一次，發現新金鑰就以彈窗請使用者確認。這段期間沒有開啟或沒有確認的錢包，之後要重新比對指紋加入錨點，所以建議保留數週。
4. 對調：新金鑰改放 `DIW_FEDERATION_KEY_FILE`（或 `_PEM`），舊金鑰改放 `DIW_FEDERATION_ADDITIONAL_KEY_FILE`（或 `_PEM`，只放公鑰即可），重新啟動。
5. 再等一段效期後移除舊金鑰，並請上級更新登錄。錢包發現舊金鑰不再公布時，會請使用者確認是否移除。有設歷史金鑰檔時，用 `diw-server federation-retire` 登錄舊金鑰（第 8 節）。

**金鑰外洩時不要用這個流程。** 直接換成新金鑰並請上級更新登錄；若是 Trust Anchor 的金鑰，請使用者移除錨點後以新指紋重新加入。以 `diw-server federation-retire <金鑰檔> compromised` 登錄到歷史金鑰檔後，還認得這台其他金鑰的錢包會在彈窗標示該金鑰已外洩。

## 7. 範例

### 7.1 常駐小主機當 Trust Anchor，Cloud Run 替它做重運算

常駐的 VPS 是 `https://diw.example.org`，也是錢包設定的服務端；Cloud Run（`https://run.example.org`）是下級，替它產生 VPS 跑不動的證明。

VPS 的 `server.conf`：

```
DIW_PUBLIC_URL=https://diw.example.org
DIW_FEATURES=relay,zktls,oprf,play-integrity,oid4vp,federation
DIW_FEDERATION_SUBORDINATES_FILE=/etc/diw-server/subordinates.json
DIW_FEDERATION_FORWARD=zkpassport,bonds-age
DIW_ZKPASSPORT_TOKEN_SHA256=<錢包使用的權杖，不可與 zkTLS 相同>
```

Cloud Run 的 `server.conf`：

```
DIW_PUBLIC_URL=https://run.example.org
DIW_FEATURES=federation,zkpassport,bonds-age
DIW_FEDERATION_AUTHORITY_HINTS=https://diw.example.org
DIW_FEDERATION_SHARE=zkpassport,bonds-age
DIW_ZKPASSPORT_TOKEN_SHA256=<只有自己知道的權杖>
```

- 要在 Cloud Run 驗證年齡證明時，它再加 `DIW_BONDS_AGE_VERIFY=true`。Bonds 年齡查驗的 `responseUrl` 是 Cloud Run 的網址，持有人的手機直接送到那裡。
- Cloud Run 的 `maxScale` 維持 1，工作與工作階段才會留在同一個執行個體；縮到 0 後的第一次請求要等它啟動。
- 部署指令、費用與驗證步驟見 [deploy.md](deploy.md) 5.1。

### 7.2 Trust Anchor 用獨立的執行個體

想讓 Trust Anchor 的名稱與之後會搬動的服務分開時，在同一台 VPS 另跑一個只做聯盟的執行個體。以下 `https://diw.example.org` 是 Trust Anchor，`https://lite.example.org` 是原本的輕量主機。

1. DNS：`diw.example.org` 指向這台 VPS（經 Cloudflare 代理時，SSL 模式用「完整（嚴格）」）。
2. 新增第二份設定 `/etc/diw-server/anchor.conf`（權限 0600）：

   ```
   DIW_PUBLIC_URL=https://diw.example.org
   DIW_FEATURES=federation
   DIW_LISTEN_PORT=8081
   DIW_DATA_DIR=/var/lib/diw-anchor
   DIW_FEDERATION_ORGANIZATION_NAME=<組織名稱>
   DIW_FEDERATION_SUBORDINATES_FILE=/etc/diw-server/subordinates.json
   ```
3. 第二個 systemd 服務：把 `deploy/systemd/diw-server.service` 複製成 `/etc/systemd/system/diw-anchor.service`，改三處：`StateDirectory=diw-anchor`、加一行 `Environment=DIW_CONFIG=/etc/diw-server/anchor.conf`、`ExecStartPre` 結尾的設定檔改成 `/etc/diw-server/anchor.conf`。記憶體上限可降到 `MemoryMax=300M`。執行 `systemctl enable --now diw-anchor`。
4. `/etc/caddy/Caddyfile` 依主機名稱轉給兩個執行個體（用 compose 時同理再加一個服務，各有自己的 env_file 與資料卷）：

   ```
   lite.example.org {
   	encode zstd gzip
   	reverse_proxy 127.0.0.1:8080
   }
   diw.example.org {
   	encode zstd gzip
   	reverse_proxy 127.0.0.1:8081
   }
   ```
5. 輕量主機照第 2 節加入聯盟，`DIW_FEDERATION_AUTHORITY_HINTS=https://diw.example.org`。
6. 以 Trust Anchor 的設定登錄它：`DIW_CONFIG=/etc/diw-server/anchor.conf /opt/diw-server/bin/diw-server federation-enroll https://lite.example.org`。
7. 備份 `/var/lib/diw-anchor/federation.pem` 與 `subordinates.json`。

### 7.3 把 Trust Anchor 搬到另一台

Entity Identifier 與金鑰不變時，錢包與下級都不必重新設定。以搬到 Cloud Run 為例：

1. 把 `federation.pem` 的內容放進新服務設定的 `DIW_FEDERATION_KEY_PEM`，`subordinates.json` 以另一個 secret 掛載並以 `DIW_FEDERATION_SUBORDINATES_FILE` 指向它；`DIW_PUBLIC_URL` 維持 `https://diw.example.org`。
2. 綁定自訂網域，確認 `https://diw.example.org/.well-known/openid-federation` 由新服務回應後，再把 DNS 改過去。
3. 停掉舊的執行個體。之後每次修改下級清單，都要更新該 secret 並部署新版本。

## 8. 選用功能

OpenID Federation 1.0 的選用部分，預設都關閉，一般聯盟不需要。端點啟用後才會列在 `federation_entity` 中繼資料。

| 功能 | 規格 | 設定 | 端點 |
|---|---|---|---|
| [核發 Trust Mark](#81-trust-mark) | 7、8.4 到 8.6 | `DIW_FEDERATION_TRUST_MARKS_FILE` | `/federation/trust-mark`、`/federation/trust-mark-status`、`/federation/trust-marked` |
| [取得別人發的 Trust Mark](#81-trust-mark) | 7 | `DIW_FEDERATION_TRUST_MARKS` 或 `DIW_FEDERATION_TRUST_MARK_SOURCES` | 無 |
| [Resolve 端點](#82-resolve-與信任鏈標頭) | 8.3 | `DIW_FEDERATION_RESOLVE` | `/federation/resolve` |
| [請求附上信任鏈](#82-resolve-與信任鏈標頭) | 4.3 | `DIW_FEDERATION_TRUST_CHAIN` | 無 |
| [歷史金鑰](#83-歷史金鑰) | 8.7 | `DIW_FEDERATION_HISTORICAL_KEYS_FILE` | `/federation/historical-keys` |
| [端點用戶端驗證](#84-端點用戶端驗證) | 8.8 | `DIW_FEDERATION_CLIENT_AUTH`、`DIW_FEDERATION_CLIENT_AUTH_REQUIRED` | 無 |
| 公布信任的錨點 | 3.1.2 | `DIW_FEDERATION_TRUST_ANCHOR_HINTS`（只有有上級的實體能設） | 無 |

Trust Mark、歷史金鑰與錨點三個 JSON 檔修改後不必重啟；改壞時沿用上一份正確內容並在 log 警告，啟動時就有錯則不會啟動。

`/federation/list` 的 `intermediate` 篩選要下級檔案的每個項目都有 `intermediate` 欄位（`federation-enroll` 會印出）；`trust_marked`、`trust_mark_type` 篩選要有 Trust Mark 檔。規格第 12 節的 OpenID Connect 用戶端登錄不適用：服務端與錢包都不是 OpenID Provider 或 Relying Party。

### 8.1 Trust Mark

核發者以 `DIW_FEDERATION_TRUST_MARKS_FILE` 指向：

```json
{
  "types": {
    "https://diw.example.org/marks/member": {"ref": "https://diw.example.org/rules", "lifetime_hours": 720}
  },
  "issued": [
    {"trust_mark_type": "https://diw.example.org/marks/member", "entity_id": "https://run.example.org"}
  ]
}
```

- `types`：這台核發的種類，每種可加 `logo_uri`、`ref`、`lifetime_hours`（預設 720）與 `delegation`。
- `issued`：發給誰。`"revoked": true` 撤銷，`expires_at` 提早到期。撤銷或刪除項目後，已發出的標記在狀態端點立即變成 `revoked`。發給自己的標記會自動放進自己的 Entity Configuration。
- 這台是 Trust Anchor 時，自己核發的種類自動列入 `trust_mark_issuers`。授權其他核發者時在檔案加 `"trust_mark_issuers": {"<種類>": ["<entity id>"]}`，空陣列代表任何人。
- 種類屬於其他單位時，Trust Anchor 加 `"trust_mark_owners": {"<種類>": {"sub": "<擁有者>", "jwks": {...}}}`；擁有者執行 `diw-server federation-delegate <種類> <核發者 entity id> [天數]`，核發者把輸出放進該種類的 `delegation`。

持有者二擇一：把標記直接寫在 `DIW_FEDERATION_TRUST_MARKS`；或由服務端自動取得並在到期前更新，核發者與種類以空白分開，多組以逗號分開：

```
DIW_FEDERATION_TRUST_MARK_SOURCES=https://diw.example.org https://diw.example.org/marks/member
```

### 8.2 Resolve 與信任鏈標頭

- `DIW_FEDERATION_RESOLVE=true`：別人可以請這台解析某個實體，回應含信任鏈、套用政策後的中繼資料與驗證過的 Trust Mark。錢包在中間實體或查驗端暫時連不上時會問錨點的這個端點，取回的信任鏈仍由錢包自己驗證。陌生人能藉它讓服務端連線到外部網址，所以只連公開的 HTTPS 位址，並以 `DIW_FEDERATION_RESOLVE_PER_ADDRESS`（每位址每小時 60）與 `DIW_FEDERATION_RESOLVE_TOTAL`（合計 1000）限制。
- `DIW_FEDERATION_TRUST_CHAIN=true`：網頁查驗端以 `openid_federation` 出示的請求與 resolve 的回應附上這台的信任鏈，錢包不必再連線到聯盟。

這台有上級時，兩項都需要 `DIW_FEDERATION_ANCHORS_FILE`，內容是 `{"anchors": [...]}`，項目由 `diw-server federation-enroll <Trust Anchor>` 印出，加入前請比對指紋。沒有上級時自己就是錨點，不必設定。

### 8.3 歷史金鑰

`DIW_FEDERATION_HISTORICAL_KEYS_FILE` 指向 `{"keys": [...]}`。每把停用的金鑰以 `diw-server federation-retire <金鑰檔> [unspecified|compromised|superseded]` 印出項目（只含公鑰），不寫原因代表正常到期。標示 `compromised` 的金鑰簽過的 Trust Mark 一律視為無效。

### 8.4 端點用戶端驗證

`DIW_FEDERATION_CLIENT_AUTH` 列出可以驗證身分的端點，`DIW_FEDERATION_CLIENT_AUTH_REQUIRED` 列出必須驗證的端點，名稱為 `fetch`、`list`、`resolve`、`trust_mark`、`trust_mark_status`、`trust_mark_list`、`historical_keys`。方法是 `private_key_jwt`，以下級的聯盟金鑰簽署，或以能沿信任鏈到 `DIW_FEDERATION_ANCHORS_FILE` 錨點的實體的聯盟金鑰簽署。

錢包不驗證身分：`fetch` 設為必須時，沒有錢包能確認經過這台的信任鏈；`trust_mark_status` 設為必須時，錢包查不到標記狀態。
