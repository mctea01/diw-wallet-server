# 功能與設定

性質：現行。每個功能做什麼、要設哪些值、哪些值是 secret。部署步驟見 [deploy.md](deploy.md)；信任聯盟另見 [federation.md](federation.md)；介面與理由見 [DESIGN.md](DESIGN.md)；完成與驗收狀態見 [STATUS.md](STATUS.md)。所有設定鍵的說明與預設值以 [deploy/server.conf.example](../deploy/server.conf.example) 為準（由程式產生）。

## 1. 一覽

`DIW_FEATURES` 以逗號列出要開的功能，預設只有 `relay`。各功能的說明與設定見第 4 節的同名小節。

| 功能（`features` 的值） | 用途 | 必填設定 | 只放 secret 的值 | 存取權杖 | 原生程式庫 | 1 GB 主機 |
|---|---|---|---|---|---|---|
| `relay`（預設） | 中繼 | 無 | 無 | 不需要 | 不需要 | 可 |
| `zktls` | zkTLS 查驗主機 | `DIW_ZKTLS_TOKEN_SHA256` | 簽章金鑰 | 需要 | `tlsn`（相容版有） | 可，一次一個查驗 |
| `bonds-age` | Bonds 年齡查驗 | 無 | 無 | 不需要 | 只有 `DIW_BONDS_AGE_VERIFY=true` 時 | 轉送可，主機驗證不可 |
| `verifier` | 網頁查驗端 | 無 | 查驗端金鑰與憑證、`DIW_VERIFIER_ACCESS_TOKEN` | 可選的存取碼 | 只有 `DIW_VERIFIER_ZK=true` 時 | 可 |
| `twfido` | 行動自然人憑證簽署 | `DIW_TWFIDO_SERVICE_ID` | `DIW_TWFIDO_AES_KEY` | 需要 | 不需要 | 可 |
| `federation` | 信任聯盟 | 無 | 聯盟金鑰 | 不需要 | 不需要 | 可 |
| `oprf` | 本專案 OPRF | 無 | `DIW_OPRF_KEY` | 需要 | `oprf`（相容版有） | 可 |
| `play-integrity` | Play Integrity | 無 | Cloud 專案編號與兩把金鑰 | 需要，可改公開 | `oprf`（相容版有） | 可 |
| `oid4vp` | OpenID4VP 轉送信箱 | 無 | 無 | 需要 | 不需要 | 可 |
| `zkpassport` | 自己的 zkPassport 證明器 | `DIW_ZKPASSPORT_TOKEN_SHA256` | 無 | 專用權杖 | `zkpdf`（只有完整版） | 不保證，建議另一台 |
| `zkpdf` | 自己的 zkPDF 證明器 | `DIW_ZKPDF_TOKEN_SHA256` 或 `DIW_ZKPASSPORT_TOKEN_SHA256` | 無 | 專用權杖 | `zkpdf`（只有完整版） | 不可 |

所有部署都要設 `DIW_PUBLIC_URL`。端點 `/healthz`（健康檢查）與 `/info`（版本、功能與設定摘要）一律提供，不必啟用。

## 2. 常見組合

`deploy/examples/` 有可以直接改的範例，秘密欄位留空並註明怎麼產生：

| 範例 | 功能 | 用途 |
|---|---|---|
| [small-host.conf](../deploy/examples/small-host.conf) | `relay,zktls,oprf,play-integrity,oid4vp` | 1 GB VPS：錢包需要的公開服務全部放一台；原生程式庫用相容版也可以 |
| [own-prover.conf](../deploy/examples/own-prover.conf) | `zkpassport,zkpdf` | 另一台記憶體較大的主機，只替自己的錢包產生 zkPassport 與 zkPDF 證明 |

## 3. 共通規則

**秘密放哪裡。** 表中「只放 secret 的值」寫在權限 0600 的 `server.conf`，或 Cloud Run 的 Secret Manager、Cloudflare 的 secret；不要提交、不要貼到對話或 issue。`diw-server config` 與 `/info` 都只顯示 `<set>`，金鑰、權杖與憑證從不寫入 log。

**存取權杖。** 設定只存 SHA-256，由 `diw-server hash-token` 算出；可用逗號列多個，方便輪換。權杖本身交給要使用這台主機的人填進錢包，或由錢包「分享設定」時勾選一併分享。

- `twfido`、`oprf`、`play-integrity`、`oid4vp` 各有自己的 `DIW_<功能>_TOKEN_SHA256`，未設定時沿用 `DIW_ZKTLS_TOKEN_SHA256`。錢包只填一個權杖，所以另外設定時，兩者都要含錢包用的那一個。
- `zkpassport` 與 `zkpdf` 收的是護照資料與文件內容，不沿用、也不可等於 zkTLS 權杖：zkTLS 權杖可能隨分享連結給了別人。

**金鑰檔。** 自架主機第一次啟動時自動產生簽章、查驗端與聯盟金鑰，放在資料目錄（權限 0600），之後沿用。不保存磁碟的平台（Cloud Run、Cloudflare）要先以 `diw-server keygen` 產生，把整份 PEM 放進設定：

| 金鑰 | 產生 | 自動產生的位置 | 放進設定 | 更換的影響 |
|---|---|---|---|---|
| 簽章金鑰（`zktls`） | `keygen <檔案> <對外網址>` | `data_dir/signing.pem` | `DIW_SIGNING_KEY_PEM` | 根憑證指紋改變，所有錢包要重新確認信任 |
| 查驗端 DID 金鑰（`verifier`） | `keygen <檔案> <對外網址> verifier` | `data_dir/verifier/verifier-key.pem` | `DIW_VERIFIER_KEY_PEM` | 查驗端的 DID 改變，錢包要重新確認 |
| 查驗端 X.509（`verifier`） | `keygen <檔案> <對外網址>` | 見 4.4 | `DIW_VERIFIER_X509_PEM` | `x509_hash` 的 client_id 與頁尾指紋改變 |
| 聯盟金鑰（`federation`） | `keygen <檔案> <對外網址> federation` | `data_dir/federation.pem` | `DIW_FEDERATION_KEY_PEM` | 要照 [federation.md](federation.md#6-更換聯盟金鑰) 的步驟 |
| OPRF 金鑰（`oprf`） | `oprf-keygen` | 不自動產生 | `DIW_OPRF_KEY` | 所有加鹽識別碼改變，舊的不再對得上 |

請備份這些金鑰。

**原生程式庫。** 需要它的功能在缺少對應後端時，服務照常啟動，但 `/healthz` 回 503；`diw-server native-check` 說明原因。完整版與相容版的差別見 [deploy.md](deploy.md) 第 7 節。

## 4. 各功能

### 4.1 中繼（`relay`）

讓不在同一網路的兩個裝置連線（`/zktls/relay/{room}`）。只轉送端對端加密的資料，不儲存任何內容。

### 4.2 zkTLS 查驗主機（`zktls`）

以 TLSNotary 的 proxy 模式查驗持有人對政府查驗頁的網頁證明，並簽發網頁證明回執（`/zktls/*`）。只查驗已安裝簽章版型包中的頁面。

- 建立查驗需要存取權杖，避免主機被當成免費的公證方。
- 簽章金鑰的根憑證指紋列在 `/info`，錢包加入服務端時讓使用者比對後加入信任。

### 4.3 Bonds 年齡查驗（`bonds-age`）

與 Bonds 查驗網站相同的 API（`/api/zkp/*`）。預設只轉送證明包，由查驗方的手機驗證。

設 `DIW_BONDS_AGE_VERIFY=true` 時改在主機驗證：需要較大的記憶體，並下載 zkID 6.0.0（本錢包預設）與 Bonds 相容的 zkID 5.0.0 兩版驗證金鑰（各約 0.4 GB）。兩版證明都能驗，收到 Bonds 相容版時在狀態加註提示。

### 4.4 網頁查驗端（`verifier`）

`/verify` 網頁讓查驗方選擇錢包支援的任一種證件（或自訂 DCQL），持卡人以 QR Code、在同一台裝置直接開啟皮夾，或瀏覽器的數位憑證 API 出示，頁面顯示判定與揭露的欄位。

| 設定 | 作用 |
|---|---|
| `DIW_VERIFIER_ACCESS_TOKEN` | 只有知道存取碼的人能建立查驗 |
| `DIW_VERIFIER_ANCHORS_FILE` | 額外信任的發證者根憑證（PEM），例如測試用的 PID 發證者 |
| `DIW_VERIFIER_ZK=true` | 加上零知識證明的查驗（見下） |
| `DIW_VERIFIER_X509_PEM` | 指定標準查驗用的 X.509 金鑰與憑證 |

- **查驗端身分**：標準查驗用的 X.509 金鑰與憑證，啟用 `zktls` 時就是它的簽章金鑰，錢包加入信任後顯示 T2。沒有 zkTLS 時用 `data_dir/verifier/x509.pem`，`/info` 的 `signing` 改列它的根憑證供錢包比對（`signing_generate=false` 時每次啟動另產生，請改設 `DIW_VERIFIER_X509_PEM`）。自己指定的憑證與 zkTLS 的根不同時，錢包要另外信任它。
- **零知識證明**：需要完整版原生程式庫；只有相容版時可請聯盟成員驗算（[federation.md](federation.md#51-網頁查驗端的零知識證明zk-verify)）。可驗文件衍生憑證的 zkPDF 證明、zkPassport 護照證明與行動駕照的 Longfellow 證明；本機或聯盟能查驗年齡證明時再多一個年齡證明選項。結果中有證明時，查驗方可在瀏覽器以 WebAssembly 再驗一次。
- 數位憑證 API 需要 HTTPS 的 `DIW_PUBLIC_URL`，回應綁定其 origin。

### 4.5 行動自然人憑證簽署（`twfido`）

以這台服務端的 SP 帳號向內政部要求簽署（`/twfido/sign`），SP 金鑰不必放進 App。需要內政部核發的 SP 帳號：`DIW_TWFIDO_SERVICE_ID` 與 `DIW_TWFIDO_AES_KEY`（base64 的 32 位元組），測試帳號另設 `DIW_TWFIDO_ENVIRONMENT=uat`。

建立簽署需要存取權杖，避免被用來對任意身分證號推播。服務端看得到身分證號與要簽的位元組（不含文件），只放在記憶體；簽章由錢包自行驗證。

### 4.6 信任聯盟（`federation`）

以 OpenID Federation 1.0 公布這台服務端的身分，錢包信任聯盟的 Trust Anchor 後不必逐台比對指紋，成員之間也可以替彼此回應功能。加入、建立、轉送、換金鑰與選用功能都在 [federation.md](federation.md)。

### 4.7 本專案 OPRF（`oprf`）

錢包以 zkPassport 電路產生「加鹽唯一識別碼」時使用的單一金鑰 OPRF（`/oprf/v1/*`，錢包 `docs/design/zkpassport.md` 5.5）。服務端只看到盲化後的點，看不到護照資料。

`diw-server oprf-keygen` 印出新金鑰（`DIW_OPRF_KEY=0x…`，有原生 OPRF 時一併印出公鑰）。換鑰時同時改 `DIW_OPRF_KEY_ID`。每個位址每小時有次數上限（`DIW_OPRF_PER_ADDRESS`、`DIW_OPRF_TOTAL`）。

### 4.8 Play Integrity（`play-integrity`）

錢包回應要求「平台完整性」人臉比對的 zkPassport 請求時，替它解開並檢查 Google 的權杖（`/integrity/v1/*`，錢包 `docs/design/zkpassport.md` 5.5）。

1. 在 Play Console「Play Integrity API」的傳統要求選擇自行管理回應加密金鑰並下載（步驟見錢包 `docs/google-play.md` 3.2）。
2. 設定三個只放 secret 的值：`DIW_PLAY_INTEGRITY_CLOUD_PROJECT`、`DIW_PLAY_INTEGRITY_DECRYPTION_KEY`、`DIW_PLAY_INTEGRITY_VERIFICATION_KEY`（後兩者為 base64）。
3. 套件名稱不是 `diw.wallet.app` 時設 `DIW_PLAY_INTEGRITY_PACKAGE`。

`/info` 只列套件名稱與驗證金鑰的雜湊（`playIntegrity.keyHash`），本錢包的查驗端以它核對。

#### 給其他人的錢包使用

權杖由 Google 以 App 擁有者的金鑰加密，只有持有該 App 金鑰的服務端能解開。所以使用本專案 App 的人只能用 App 擁有者的服務端；Fork 改了套件名稱時，在自己的 Play Console 設定自己的三個 secret。

App 擁有者要讓別人的錢包也能使用時，設 `DIW_PLAY_INTEGRITY_PUBLIC=true`：

- 兩個端點不再需要存取權杖，仍只解開自己套件的權杖，並受 `DIW_PLAY_INTEGRITY_PER_ADDRESS` 與 `DIW_PLAY_INTEGRITY_TOTAL` 限制。
- Cloud 專案編號因此公開（錢包向 Google 要權杖需要它），他人可能用掉你的每日配額，所以預設關閉。兩把金鑰仍只在 secret。
- 錢包在「零知識證明」設定的「Play Integrity 服務」填這台的網址即可，不必信任它，也不必是錢包的正式服務端。

#### 由自己的服務端代轉

其他人自架的服務端可以替自己的錢包使用者代為設定，不需要金鑰、不必加入聯盟，也不要在 `DIW_FEATURES` 加 `play-integrity`：

```
DIW_PLAY_INTEGRITY_UPSTREAM=https://<開啟公開模式的服務端>
```

- 錢包使用者不必另外設定。存取方式與次數上限照這台自己的設定（`DIW_PLAY_INTEGRITY_TOKEN_SHA256` 或 `DIW_PLAY_INTEGRITY_PUBLIC`）。
- 上游只看得到這台的位址，這台所有錢包共用上游的每位址上限。使用的人多時，請上游調高 `DIW_PLAY_INTEGRITY_PER_ADDRESS`，或改用信任聯盟轉送（上游以每個錢包分別計次）。
- 上游沒開公開模式或連不上時，錢包會收到 502 `upstream_unavailable`。

### 4.9 OpenID4VP 轉送信箱（`oid4vp`）

手機當查驗方做線上查驗時，代收持卡人錢包取得請求與送出回應的網址（`/oid4vp/v1/*`）。回應以查驗方手機的金鑰加密，服務端只轉存密文；取走一次即刪除，未取走的 10 分鐘後刪除，全部只在記憶體。

### 4.10 自己的 zkPassport 證明器（`zkpassport`）

手機較慢或記憶體不足時，錢包把護照晶片的 SOD 與 DG1（不含照片）送到自己的服務端產生回應證明，再由手機送出（`/zkpassport/v1/jobs`）。

- 晶片資料與結果只放在記憶體，結果讀取一次即刪除，未讀取的 10 分鐘後刪除。
- 一次證明一個。記憶體高峰視護照簽章演算法而定，約 1 至 2 GB。
- 建議與分享給他人的服務端分開，另跑一個只做證明的執行個體。

### 4.11 自己的 zkPDF 證明器（`zkpdf`）

錢包把要證明的 PDF 頁面內容送到自己的服務端產生 zkPDF 證明，再由手機驗證後使用（`/v1/zkpdf/jobs`）。

- 服務端看得到那幾頁的內容（含沒有要揭露的欄位），看不到整份 PDF。請求與結果只放在記憶體，結果最多留 10 分鐘。
- 與 zkPassport 共用，一次證明一個。啟動時下載約 200 MB 的電路檔，證明時約需 2.5 GB（手機版電路）到 4 GB（桌面版）記憶體。
- 錢包在「設定 > 零知識證明」進階的自架主機填這台的網址與權杖，兩種證明都由它處理。
- 端點與錢包 repo 的 `tools/zk-prover-server` 相同，擇一使用即可。

### 4.12 臨時證明器（`diw-server prover`）

不是 `features` 的值，而是一個指令：不需設定檔與權杖，在家用電腦執行後印出一次性的 QR Code，錢包掃描即可在同一個內網使用 zkPassport 與 zkPDF 證明器及 zkTLS 查驗主機（一次配對全部適用）；關閉程式即結束。下載與執行見 [deploy.md](deploy.md) 第 9 節。

## 5. 在錢包設定服務端

在錢包設定的「零知識證明」頁的「正式服務端」填入 `https://<你的網域>`，同一個網址用於中繼、zkTLS 查驗主機與年齡查驗主機。啟用 `zktls` 時：

1. 填入存取權杖並儲存。
2. 按「加入信任」，把畫面上的 SHA-256 與 `/info` 的 `signing.rootSha256`（或部署時 `keygen` 印出的值）逐字比對，相符再確認。之後這台主機簽的查驗請求與回執會以使用者匯入（T2）顯示；啟用 `verifier` 時，網頁查驗端的 DID 也一併加入信任，出示時顯示為使用者信任（T2）。服務端屬於信任聯盟時，確認視窗可以一併信任聯盟；已信任聯盟時由錢包自動確認，不必比對（[federation.md](federation.md#4-錢包端)）。

其他人要用同一台服務端時，按「分享設定」顯示 QR Code 或複製 `diw-server://` 連結，對方掃描或貼上即可匯入；指紋隨設定一起分享，對方匯入時錢包會和服務端實際的根憑證比對，存取權杖只在勾選時才包含。

兩個錢包之間只需要一方有服務端：

- 網站查驗：出示方在同意畫面按「顯示我的服務端 QR Code」，查驗方在等待畫面按「使用對方的服務端」掃描，查驗方會改在對方服務端的中繼開房間。兩方都有服務端時，查驗方在兩台都開房間，出示方依「雙方都有服務端時」的選擇（優先自己、優先對方、只用自己）挑一台。
- 年齡查驗：查驗方沒有服務端時，同樣可掃描對方分享的服務端，請求改經對方的服務端轉送。
- 對方的服務端只用在這一次查驗，不會加入信任或儲存。

其他功能：

- `oid4vp`：錢包的「查驗」頁做線上查驗會在這台服務端開轉送信箱，持卡人掃描的 QR Code 指向這台服務端；兩台手機在同一個區網時也可改用區網直連，不經服務端。
- `twfido`：錢包以行動自然人憑證簽署時可選「正式服務端的 SP」（設定了正式服務端時為預設），使用同一個存取權杖。
