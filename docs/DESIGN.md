# DIW 正式服務端設計（diw-wallet-server）

性質：設計規格。這份文件寫介面、約定與理由，不記錄進度；各功能做到哪裡、哪些待驗收見 [STATUS.md](STATUS.md)。

## 1. 目的與範圍

錢包的部分功能需要一台可公開連線的主機。`test-servers` 只供測試，不適合正式環境。本服務是獨立的 repo 與部署單位，與錢包的關係只有兩點：

- 協定相同：沿用錢包已使用的端點，App 不需要另外的分支邏輯。
- 共用程式碼：透過釘選版本引用錢包 repo 的 `core`（協定、簽章、zkTLS 查驗與回執）與原生程式庫。

| 功能 | 版本 | 說明 | 1 GB 主機 |
|---|---|---|---|
| 中繼 | v1 | `/zktls/relay/{room}`，兩端各連一次後轉送二進位訊框；只看得到 Noise 密文，不參與信任，不儲存 | 可 |
| zkTLS 查驗主機與 notary | v1 | `/zktls/profiles`、`/zktls/sessions`；以 TLSNotary proxy 模式查驗持有人的網頁證明，並簽發網頁證明回執（持有人主動產生時使用） | 一次查驗一個；測試 JVM（主機與持有人同程序）峰值約 345 MB，cgroup 實測未做 |
| 自己的 zkPDF 證明器 | v1（可選） | `/v1/zkpdf/jobs`，錢包 p4-zkp.md 第 8 節「送到自架主機產生」；主機會看到要證明的頁面內容，看不到整份 PDF | 不可，需數 GB 記憶體 |
| 網頁查驗端 | v1（可選） | `/verify` 網頁與 `/api/oidvp/*`，以官方查驗端的方言向政府數位憑證皮夾請求卡片，也可查驗 Bonds 自然人憑證自發卡 | 可 |
| Bonds 年齡查驗主機 | v1（可選） | `/api/zkp/*`，與 Bonds 查驗網站相同；預設只轉送，由查驗方手機驗證，可設定在主機驗證 | 轉送可；主機驗證不可（需載入 432 MB 驗證金鑰） |
| 行動自然人憑證簽署 | v1（可選） | `/twfido/sign`，以服務端的 SP 帳號向內政部要求簽署，SP 金鑰不放進 App | 可 |
| 本專案 OPRF | v1（可選） | `/oprf/v1/key`、`/oprf/v1/evaluate`，zkPassport 加鹽唯一識別碼的單一金鑰 OPRF，金鑰不放進 App | 可（每次評估為一次純量乘法與證明） |
| Play Integrity | v1（可選） | `/integrity/v1/config`、`/integrity/v1/decode`，替自己的錢包解開 Play Integrity 權杖，供 zkPassport 人臉比對的平台完整性等級；金鑰不放進 App | 可（相容版原生程式庫即可） |
| 自己的 zkPassport 證明器 | v1（可選） | `/zkpassport/v1/jobs`，替使用者自己的錢包產生 zkPassport 回應證明；主機會看到 SOD 與 DG1（不含照片） | 不保證，記憶體高峰視 DSC 簽章演算法而定 |
| 臨時證明器 | v1（可選） | `diw-server prover`，內網限定、一次性 QR 配對、釘選憑證的 TLS 加上封裝，不需設定檔與權杖 | 同上 |
| 信任聯盟 | v1（可選） | `/.well-known/openid-federation`，OpenID Federation 1.0 的 Entity Configuration；可當上級（`/federation/fetch`、`/federation/list`） | 可 |

## 2. 技術選擇

- Kotlin、Ktor（CIO 引擎）、JVM 21，版本與錢包一致，記在 `gradle/libs.versions.toml`。2026-11-05 由 Netty 改為 CIO：Ktor 在 GraalVM native image 只支援 CIO，兩種執行方式因此共用同一份程式。
- 不用 Rust 重寫：zkTLS 查驗、描述檔檢查與回執簽發都在錢包的 `core`（`ZkTlsVerification`、`ZkTlsCheck`、`WebProofCredentials`）。重寫一份會讓兩邊的協定逐漸分歧。
- `core` 的引用方式：錢包 repo 以 git submodule 釘選在指定 commit，用 Gradle composite build 建置。升級時改 submodule 指標，CI 驗證通過才發佈。
- 原生程式庫：在 CI 以錢包的 `native/build.sh` 建置。映像與發行檔是 linux-x86_64，功能為 `openac,tlsn,oprf,zkpdf,bb5`；臨時證明器的下載另建各系統的版本（`zkpdf,bb5`）。VPS 不編譯 Rust。
- 原生程式庫只在需要它的功能（`zktls`、`oprf`、`zkpassport`、`zkpdf`、`play-integrity`、`bonds_age_verify`、`verifier_zk`）啟用時載入，其餘功能與程式庫無關，所以任何 CPU 與 glibc 都能啟動服務。Linux 的發行檔另附相容版（`linux-x86_64-compat`）：不含 Barretenberg，以 Zig 對 glibc 2.28 連結、基準指令集、不需 C++ 執行環境。錢包 `core` 的 `ZkNative` 依 `/proc/cpuinfo` 與能否開啟決定用哪一版（完整版的 Barretenberg 是 x86-64-v2，不支援的 CPU 不開啟，避免非法指令結束程序）；CPU 具備全部 x86-64-v3 指令時優先用加速版 `linux-x86_64-v3`。`native_library` 可指定另外建置的程式庫；`diw-server native-check` 印出結果與原因。
- 建置需要 Android SDK：錢包的 `core` 是含 Android 目標的 Kotlin Multiplatform 函式庫，composite build 會一併設定。只在 CI 與開發機需要，執行環境不需要。
- 容器映像只放建好的發行檔（`./gradlew installDist`），不在映像內編譯。

## 3. 對外介面

### 3.1 中繼

`GET /zktls/relay/{room}`（WebSocket）。`room` 是 16 bytes 的 base64url；每間最多兩條連線。限制都可設定：

| 限制 | 預設值 |
|---|---|
| 同時房數 | 64 |
| 存活時間 | 15 分鐘 |
| 雙向總量 | 256 MB（MPC 模式傳輸量為數十 MB） |
| 單一訊框 | 128 KB |
| 每個 IP 的同時連線 | 8 |

房間結束時，中繼以關閉原因告訴兩端是哪種情況，錢包據此說明是誰或哪個限制中斷了連線：`Peer left`（對方離開）、`Room limit`（超過總量或單一訊框）、`Room expired`（超過存活時間）。拒絕加入時是 `Room unavailable`（房間已滿或房數已達上限）、`Too many connections`（同一 IP 連線過多）、`Malformed room`。

### 3.2 zkTLS 查驗主機

| 方法 | 路徑 | 認證 | 說明 |
|---|---|---|---|
| GET | `/zktls/profiles` | 無 | 可查驗的頁面（已安裝的簽章範本包） |
| POST | `/zktls/sessions` | `Authorization: Bearer <token>` | 建立工作階段，回傳簽章請求與輪詢權杖 |
| GET | `/zktls/sessions/{sid}?token=` | 輪詢權杖 | 狀態與結果 |
| GET | `/zktls/sessions/{sid}/ws` | 請求中的一次性工作階段 | 持有人連入並證明 |

建立工作階段必須帶存取權杖，避免主機被他人當成免費的 notary 或 proxy。proxy 模式下主機會連往目標網站，但只連已安裝描述檔的 `host` 與 `port`，不接受請求中夾帶的描述檔。

- 建立：本體 `{"profile","fields","purpose"}`（上限 16 KB，`purpose` 截為 100 字），回傳 `sessionId`、輪詢用 `token`、`request`（`diw-zktls://` 連結）與 `expiresAt`。錢包的 `ZkTlsFlow` 主動查驗與替他人查驗都用這個端點。
- 請求以主機的簽章金鑰簽署（`x5c` 帶葉憑證與根），傳輸為 `wss://<public_url>/zktls/sessions/{sid}/ws`、模式 `proxy`。
- 查驗沿用錢包 `core` 的 `ZkTlsVerification.verify` 與 `ZkTlsCheck.check`；伺服器憑證的信任根為 Mozilla 公開根加錢包內建的 GPKI 錨點。持有人要求時以同一把金鑰簽發網頁證明回執（`WebProofCredentials.receipts`）。
- 狀態：`waiting`、`verifying`、`done`（附 `outcome`）、`failed`（附 `reason`）；簽發回執時加 `receipt: true`。
- 限制：同時工作階段 16、每個位址 4、同時查驗 1（其餘連線以 `TRY_AGAIN_LATER` 關閉，持有人重試）；到期後再保留 5 分鐘供輪詢。結果只在記憶體。
- 版型包：與錢包相同的簽章範本包（`zk-templates.jwt`），以錢包釘選的公鑰驗證；來源依序為資料目錄的快取、`zktls_templates_file`、錢包 Release。每 12 小時更新，較新的版本寫回快取。

### 3.3 健康與資訊

- `GET /healthz`：程序與原生程式庫都正常時回 200，供容器與 systemd 檢查。
- `GET /info`：版本、啟用的功能、原生程式庫的後端，以及 `signing`（根憑證主體、`rootSha256` 與根憑證 PEM，供使用者在錢包內比對後加入信任）與 `templatesVersion`。另有 `settingsSha256`（設定摘要，5.5）、`platform`，啟用 `federation` 時有 `federation`（`entityId`、`authorityHints`、`superior`）。

### 3.4 錢包端的修改（在錢包 repo，已實作）

- 設定改為一個「正式服務端」網址，同時用於中繼、zkTLS 查驗主機與年齡查驗主機（`zkVerifierUrl`），不必分別填寫。
- 選填的存取權杖，存在加密儲存，只送到該主機。
- 加入服務端時一併加入信任（2026-10-25 使用者要求）：錢包讀取 `/info` 的簽章根憑證與 SHA-256 指紋，顯示給使用者確認後，以正式環境、zkTLS 查驗方與網頁證明回執發行者的角色加入自訂信任（與使用者匯入的根相同，T2）。之後主機簽的查驗請求與回執經 `TrustRegistry.decide` 判定為 T2。未加入信任時以 T3 強提示，仍可使用（沿用現有信任模型）。
- 同一次確認也信任網頁查驗端的 DID（`/info` 的 `verifierDid`）：加入錢包的使用者信任 DID（只有查驗方角色，T2），持卡人出示給這台服務端時不再顯示 T3。DID 只由使用者輸入的網址與 TLS 確認，沒有另外的指紋。
- 服務端換鑰或換查驗端 DID 時，錢包不自動接受，需使用者重新確認。
- 實作：錢包的 `ServerModel`（讀取 `/info`、自行計算指紋並與服務端回報的比對、以 `server:<host>` 來源加入查驗方與發行者兩個角色的使用者錨點，換鑰時移除舊錨點）、設定的「零知識證明」頁「正式服務端」區塊（網址、權杖、加入信任與換鑰警示），`ZkTlsFlow` 只對設定的服務端帶 `Authorization: Bearer`。
- 設定分享（2026-11-05）：`diw-server://v1?c=<base64url JSON>`，鍵為 `url`、`name`、`root`（簽章根憑證 SHA-256）、`did`、`fed`（Entity Identifier）、`features`、`token`（只在分享者勾選時）。錢包以 QR Code 或連結分享（`core` 的 `ServerShare`），匯入後讀 `/info`，根憑證或 DID 與分享的不同就拒絕，相同才詢問是否信任。
- 信任聯盟（2026-11-05）：服務端 `/info` 有 `federation.entityId` 時，錢包以使用者加入的 OpenID Federation Trust Anchor 解析信任鏈（實體類型 `diw_wallet_server`），中繼資料的 `signing_root_sha256` 與 `verifier_did` 都和服務端回報的相同時，在確認畫面註明由聯盟確認；不同時拒絕。
- 兩方的服務端（2026-11-05）：只需一方有服務端。網站查驗的查驗方在每個中繼開一個房間（自己的與掃描到的對方服務端，最多 3 個，`ZkTlsEngine.open(lan, relayUrls)`），請求列出所有房間；出示方依設定 `serverPolicy`（`prefer_own` 預設、`prefer_peer`、`own_only`）排序，`own_only` 不走其他服務端的中繼。出示方可在同意畫面顯示自己的服務端 QR Code（不含權杖），查驗方掃描後以同樣的欄位重新產生請求。年齡查驗的查驗方依同一設定在兩台中選一台當主機。對方的服務端只用在當次查驗，不加入信任、不儲存。

### 3.5 Bonds 年齡查驗主機（`bonds-age`）

API 與 Bonds 查驗網站及錢包的測試伺服器相同，錢包的年齡查驗流程（`BondsAgeVerifierFlow`）不需修改：

| 方法 | 路徑 | 說明 |
|---|---|---|
| GET | `/api/zkp/config` | 可用模式（`relay`，主機可驗證時加 `server`） |
| POST | `/api/zkp/sessions` | 建立請求，回傳請求 QR 內容與輪詢權杖 |
| POST | `/api/zkp/response/{id}` | 持有人送出證明包（上限 6 MB），回覆判定 |
| GET | `/api/zkp/sessions/{id}?token=` | 狀態；轉送模式下回傳待驗的證明包；收到證明後附 `packageVersion`，是 1（Bonds 相容）時另附 `notice` 提示 |
| POST | `/api/zkp/sessions/{id}/cancel?token=` | 取消查驗，不再接受證明，也不再占用名額 |
| POST | `/api/zkp/sessions/{id}/verdict?token=` | 轉送模式下查驗方手機回傳判定，再轉給持有人 |

- 轉送模式（預設）：主機不驗證，只把證明包交給建立請求的查驗方，再把判定交回持有人。證明包只含證明，不含出生日期；回覆後即丟棄。
- 主機驗證（`bonds_age_verify=true`）：需要含 OpenAC 的原生程式庫，啟動時把兩版各兩把驗證金鑰（以釘選雜湊）安裝到資料目錄，至少一版完成前只轉送。一次只驗一個，忙碌時回 503 讓持有人重送。政府卡的發卡者需在 TWDIW 信任清單（T2 以上），自發卡標示為自我聲明。
- 證明版本：證明包 version 1 是 Bonds 的 zkID 5.0.0（openac-age-v1），2 是 zkID 6.0.0（openac-age-v2，本錢包預設）。請求的 `z` 是查驗方可接受的最新版本：轉送模式用建立請求時送來的 `z`（整數 1 或 2，省略為 2，其他值回 400），因為驗證在查驗方手機上；主機驗證用已安裝金鑰中最新的版本，`z` 不影響。`z` 為 1 時請求與 Bonds 的完全相同（不帶 `z`）。主機驗證會安裝兩版的驗證金鑰，依證明包的 version 選用；收到 version 1 時接受並在狀態加註提示，方便查驗方知道對方用的是舊版。`/api/zkp/config` 列出 `packageVersions` 與主機驗證的 `serverMaxPackageVersion`。
- 限制：同時請求數 64、每個位址 8 個；請求 5 分鐘到期。

### 3.6 網頁查驗端（`verifier`）

查驗方在 `/verify` 選擇要查驗的證件（錢包支援的每一種：歐盟 PID 的 SD-JWT VC 與 mdoc、ISO 18013-5 行動駕照、ISO 23220 Photo ID、護照與文件衍生憑證、彙整身分憑證、Bonds 的 MyData 文件衍生問答（戶籍、所得、勞保）、W3C VC 的 JWT 與 Data Integrity、數位憑證皮夾卡片、自然人憑證自發卡，或自訂 DCQL），頁面提供三種出示方式，不只單一入口：

1. **QR Code**：持卡人以任何支援的皮夾掃描（跨裝置）。
2. **在這台裝置開啟**：直接開啟本錢包（Android intent 指定 `diw.wallet.app`）、證件的官方 App（數位憑證皮夾 `modadigitalwallet://`，Android 可指定 `tw.gov.moda.diw` 只開官方 App）或其他標準皮夾（`openid4vp://`；mdoc 與 SD-JWT 另提供 `haip-vp://`、`eudi-openid4vp://`，只有 mdoc 時加 `mdoc-openid4vp://`）。
3. **瀏覽器數位憑證 API**（W3C Digital Credentials API，`navigator.credentials.get`）：同一個請求同時提供 `openid4vp-v1-signed`、`openid4vp-v1-unsigned` 與只含 mdoc 查詢時的 `org-iso-mdoc`（ISO/IEC 18013-7 附錄 C），由作業系統的選單挑皮夾；回應綁定頁面的 origin。W3C 格式不在系統選單出現，頁面只對 mdoc 與 SD-JWT VC 開放這個方式。

標準查驗（OpenID4VP 1.0 與 DCQL）：

| 方法 | 路徑 | 說明 |
|---|---|---|
| GET | `/api/vp/presets` | 頁面選單的證件與 DCQL 範本，以及錢包 core `VerifierCatalog` 的憑證類型與欄位清單（`catalog`：欄位路徑、依語言的標示、分組、預設勾選、每張憑證都有的欄位） |
| POST | `/api/vp/sessions` | 建立查驗：`dcql`、`accept`（接受的保證層級）、`risk`、`clientIdPrefix`（`x509_san_dns`、`x509_hash`、`decentralized_identifier`，啟用 `federation` 時另有 `openid_federation`）、`responseMode`（`direct_post.jwt` 加密或 `direct_post`）、`purpose`、Bonds 問答的 `bondsRule`（`{"id","params"}`，隨請求物件送出為 `bonds_rule`）、`requireZk`、`forward`；`mode` 為 `dcapi` 時回傳數位憑證 API 的請求，否則回傳各皮夾的開啟連結；設定存取碼時需 `Authorization: Bearer` |
| GET | `/api/vp/request/{id}` | 簽章的請求物件（`oauth-authz-req+jwt`，x509 前綴帶 `x5c`），回覆後不再提供 |
| POST | `/api/vp/response/{id}` | 皮夾的 `direct_post` 或 `direct_post.jwt` |
| POST | `/api/vp/sessions/{id}/dcapi?token=` | 頁面轉交數位憑證 API 的回應（`{"protocol","data"}`），回傳結果 |
| GET | `/api/vp/sessions/{id}?token=` | 狀態（`waiting`、`scanned` 表示皮夾已取得請求、`done`、`expired`）與結果 |
| POST | `/api/vp/sessions/{id}/cancel?token=` | 頁面取消、重新建立或關閉時結束這個查驗（關閉時以 `navigator.sendBeacon`），皮夾不能再取得或回應它 |
| GET | `/api/vp/sessions/{id}/qr.svg?token=&link=` | 指定連結的 QR Code |

- 協定與檢查都在錢包 core（`PresentationVerifier`、`DcApiRequests`、`RequestObjectBuilder`），服務端不另外實作：mdoc 的發證者簽章、裝置簽章與 SessionTranscript；SD-JWT VC 的 KB-JWT、揭露與發證者信任；W3C JWT（jwt_vp 的持有者簽章、`aud`、`nonce`、持有者綁定，憑證的發證者簽章、類型、效期與要求的欄位）；Data Integrity 與 bbs-2023；衍生憑證的證據。結果依頁面選的保證層級（`VerificationPolicy`）與風險等級判定，逐張顯示信任層級、狀態與檢查項目。
- 發證者信任：錢包內建的信任錨點（IACA、EUTL、AATL、電子護照 CSCA 等）、TWDIW 與 DID 信任，加上 `verifier_anchors_file` 的額外根憑證（如測試 PID 發證者）。狀態清單依 `checkStatus` 查詢。mdoc 零知識證明（Longfellow）網頁查驗端不提供。
- 衍生憑證：護照衍生憑證的範本要求機讀區欄位、相片與 DG1、DG2、SOD（`claim_sets` 的第二組只要每本旅行證件都有的欄位），伺服器重做被動驗證並比對每個欄位，通過時為「機關簽章文件衍生」。文件衍生憑證的範本要求文件標題、簽章者與簽章時間（`claim_sets` 依序退到只要標題或檔名）。彙整身分憑證（以個人資訊為基礎，欄位來自已有憑證與檔案）的範本要求姓名、出生日期與身分證號，`claim_sets` 依序退到較少的欄位，證據逐欄列出來源與信任等級，結果一律是「持有人衍生」，頁面會自動勾選該層級。兩者都可在頁面加上其他欄位（加到每一組）；沒列欄位的 SD-JWT 查詢不會揭露任何可選擇揭露的欄位。vct 取錢包 core 的 `IdentityBundle.VCT`，子模組更新後跟著變。Bonds 問答的範本由頁面填參數（戶籍：縣市與選填的月數；所得：年度與門檻；勞保：日期），只要求問題對應的欄位，結果屬「持有人衍生」；問答只走連結與 QR Code，數位憑證 API 的請求不帶 `bonds_rule`，因此不提供。
- 查驗端身分：與錢包已信任的根憑證相同。依序取 `verifier_x509_pem`、zkTLS 的簽章金鑰（`signing.pem`，啟用 `zktls` 時），否則 `verifier_key_dir/x509.pem`（P-256 金鑰與自簽憑證，SAN 為 `public_url` 的主機名，格式同 `keygen` 產生的簽章金鑰）；沒有 zkTLS 時 `/info` 的 `signing` 與信任聯盟的 `signing_root_sha256` 改列這把憑證的根，所以加入信任的錢包看到的標準查驗請求是 T2。用於 `x509_san_dns`、`x509_hash` 與附錄 C 的讀取端驗證，`x5c` 帶到根憑證之前的整條鏈；`decentralized_identifier` 用下面的 DID。頁尾顯示根憑證 SHA-256。
- 欄位選擇：有 `catalog` 的範本在頁面列出該類型的全部欄位（依語言的標示加上請求用的欄位名稱，與錢包證件內容「顯示詳細資訊」看到的相同），範本的欄位預設勾選；改了勾選就依勾選重建 DCQL，範本原本有 `claim_sets` 時另加一組只含「每張憑證都有」的欄位作為退路。文件衍生憑證的內容欄位依文件種類分組，同名欄位一起勾選，清單外的欄位仍可手動輸入。自然人憑證自發卡（Bonds）的欄位同樣列出，取自錢包 core 的 `BondsNationalId`；數位憑證皮夾卡片的欄位由各發卡機關決定，沒有可依據的清單，維持手動輸入。
- 會話結束：只有還在等持卡人的查驗占用 `verifier_per_address` 與上限；已回覆、已過期或取消的不算（結果仍保留 5 分鐘供頁面讀取；保留的結果另有上限，每個位址與全部各為名額的 4 倍，超過時先丟最舊的）。皮夾的錯誤回應（OpenID4VP 1.0 第 8.5 節，如 `access_denied`）在 state 相符時就是這次查驗的結果，頁面顯示原因並結束；本錢包在無法出示或持卡人離開同意畫面時會送出它。`direct_post.jwt` 的錯誤回應是一般表單欄位，不加密。
- `/verify` 回應 `Permissions-Policy: digital-credentials-get=(self)`。

語言（英文、繁體中文、簡體中文、日文、韓文，與錢包相同）：

- 依序看 `?lang=`、Cookie `diw_verify_lang`、`Accept-Language`（中文先看文字再看地區；都不支援時用英文；沒有標頭的用戶端維持繁體中文）。只有使用者在頁面切換時才寫 Cookie（只含語言代碼，`Path=/verify`，一年）。回應帶 `Content-Language` 與 `Vary: Accept-Language, Cookie`。
- 文字只有兩個來源。頁面與結果的文字在 `src/main/resources/i18n/<語言>.json`；檢查訊息、欄位標示等 core 的文字由 Gradle 的 `coreMessages` 工作從錢包子模組的 `composeResources/values*/strings.xml` 取出 `core_` 鍵，放進 jar 的 `i18n/core/`，錢包與服務端不會各有一份翻譯。`VerifierText.withLanguage` 讓 core 在那次查驗使用指定語言（`CoreText.resolver` 讀協程的語言），服務端其他功能不受影響。
- 頁面標記只寫鍵（`data-t`、`data-t-placeholder` 等），由服務端填入；`app.js` 沒有文字。API 的文字欄位旁另有 `<欄位>Msg`（鍵與參數，例如 `summaryMsg`），所以切換語言時表單、等待中的查驗與結果都留在原處，只換文字。
- 查驗記得頁面目前的語言（建立時的 `lang`，輪詢時的 `lang=` 更新），core 的檢查說明以持卡人出示當時的語言產生；之後切換時頁面註明說明是哪一種語言。標準檢查的技術細節、API 的 `error_description` 與紀錄維持英文；回給數位憑證皮夾的錯誤維持繁體中文。
- 新增語言：錢包先有該語言的字串檔，再加 `i18n/<語言>.json`（鍵與佔位符要與其他語言一致）並列入 `VerifierText.languages`；`VerifierTextTest` 檢查缺漏。簡體中文先以 OpenCC 由繁體轉換再校閱，用詞依錢包 `docs/design/i18n.md` 的詞彙表。

| 方法 | 路徑 | 說明 |
|---|---|---|
| GET | `/verify/i18n/{語言}.json` | 頁面切換語言時取得的文字 |

零知識證明（`verifier_zk=true`，可選；驗算 UltraHonk 證明要有含 Barretenberg 的完整版原生程式庫，只有相容版時可交給聯盟成員，見下方「轉交聯盟成員驗算」）：

- zkPDF：文件衍生憑證的 zkPDF 證據由錢包 core 的 `ZkPdfVerifier` 檢查（版型來自與 zkTLS 相同的簽章版型包，只收正式版型；公開輸入對照重建的敘述，再逐段以原生 Barretenberg 驗證）。啟動時把兩種組成的驗證金鑰（每把數 KB，釘選雜湊）裝到 `data_dir/zk-assets`；不需要 134 MB 的 CRS，原生驗證只裝儀式的兩個常數。同一台也開 `zkpassport` 證明器時改用完整 CRS（Barretenberg 一個程序只收第一份 CRS）。
- zkPassport：頁面多一個「zkPassport 零知識護照證明」選項，查驗方勾選要揭露的欄位與條件（年滿幾歲、國籍、簽發國、人臉比對、測試證件）。服務端以錢包 core 的 `JvmZkPassportVerifier` 經 zkPassport 的轉送伺服器發出請求（開 `relay` 時另在本服務端的中繼開一個房間，本錢包可從那裡回應），以原生檢查器對照電路登錄驗證，簽發國的 CSCA 對照內建與 `verifier_anchors_file` 的護照根憑證。0.22.0 以前的電路用內附的 Barretenberg 5（`diw_bb5`）。出示入口：zkPassport 官方 App（`https://zkpassport.id/r?...`）、Android 指定本錢包（`intent:///r?...;scheme=zkpassport;package=diw.wallet.app`）與 `zkpassport:///r?...`。請求 10 分鐘內有效，持有人的 App 連上後改為 30 分鐘（舊手機讀晶片與產生證明很久），證明收齊後一定檢查完才結束；結果再保留 5 分鐘。測試證件不判定通過。
- zkPassport 人臉比對：官方 App 的 FaceMatch 一律接受；查驗方可另外接受本專案的三種（錢包 `docs/design/zkpassport.md` 5.4、5.5）：Play Integrity 平台完整性（服務端或聯盟有 `play-integrity` 時才出現）、指定 App 的 Android 金鑰證明（填套件名稱與簽章憑證 SHA-256）、持有人自行聲明。
- 頁面不因開啟 App 而中斷：`https` 連結在新分頁開啟；使用者點過連結後離開頁面不取消查驗；查驗的編號與權杖放在 `sessionStorage`，手機把背景頁面丟棄或使用者重新整理後從原處繼續，回到前景時立刻查詢狀態。沒有點過連結就關閉頁面時照舊取消。
- 行動駕照的 Longfellow 零知識出示（`mso_mdoc_zk`，錢包 core 的 `LongfellowZk`）：多一個「年滿 18 歲，零知識證明」範本，原生庫由 Multipaz 提供，不需要 Barretenberg；只有支援的平台列出。Longfellow 沒有官方的 WebAssembly 版，所以不能在瀏覽器重新驗證。
- Bonds 年齡證明（OpenAC）：`bonds-age` 在本機以 `bonds_age_verify` 驗證，或本機沒有 `bonds-age` 而 `federation_forward` 含它時，頁面多一個「年齡證明」選項，沿用 `/api/zkp/*` 的伺服器驗證模式。每次驗證要 432 MB 的金鑰，小主機只能由成員處理；這種請求由持有人把整份證明直接送給成員，信任判斷也在成員，所以頁面在建立請求之前就先詢問。
- `requireZk`：查驗規則可要求憑證附零知識證明。
- zkTLS 網頁證明不在這一頁：它要由查驗方指定網站與版型並全程連線，由 3.2 的查驗主機處理。

轉交聯盟成員驗算（`zk-verify`，4.2）：

- 適用於 `verifier_zk` 開啟、原生程式庫沒有 Barretenberg（相容版）、`federation_forward` 含 `zk-verify` 的服務端；本機能驗算時一律在本機。只交出「證明在這把金鑰下是否有效」這一步：請求內容、公開輸入與敘述的對照、電路登錄、釘選的驗證金鑰、CSCA 與保證層級都先由本機以同一個原生檢查器（`zkcheck`）完成，任何一項不符就不送出。
- 送出的只有證明、公開輸入、驗證金鑰與 Barretenberg 版本，不含名稱、請求或揭露的值。公開輸入含揭露內容與條件的雜湊，zkPassport 另有網域的雜湊、日期與持有人在本網站的專屬識別碼，所以成員可能猜出候選值少的內容；頁面在詢問時說明這些風險。
- 查驗方的選擇（`forward`）：`ask`（預設，每次詢問）、`always`（事先同意）、`never`（停用）。`ask` 時證明收齊後狀態為 `confirm`（標準查驗則是結果的 `forward.ask`），頁面列出可能處理的成員、會送出的內容與風險，按下同意才送出；10 分鐘沒有回答視為不同意。成員忙碌或沒有可用的回覆時說明原因並再問一次。
- 沒有驗算的證明標示為「未驗算」，不判定通過，也不標示為無效。成員的回應必須有聯盟簽章並涵蓋每一個證明才採用；結果頁寫明由哪一台驗算，查驗方仍可在瀏覽器重新驗證。
- 瀏覽器重新驗證：結果中有伺服器驗過的證明時，頁面提供「在瀏覽器以 WASM 重新驗證（可選）」。頁面向服務端取得證明、公開輸入與驗證金鑰（不含揭露的欄位），在 Web Worker 以 Barretenberg 官方的 bb.js WebAssembly 重做 UltraHonk 驗證（零知識、Poseidon2 transcript，與原生橋接相同的設定），逐一顯示結果與金鑰的 SHA-256。瀏覽器只重做密碼學檢查；公開輸入是否對應這張證件與請求仍由服務端判斷，頁面並列兩邊結果。zkPDF 只在服務端實際檢查過敘述時才提供（原生不可用時不提供）。
- 瀏覽器驗證程式在 `web/zk` 建置：`npm ci` 依 `package-lock.json`（完整性雜湊）安裝 `@aztec-foundation/bb.js` 6 與 `@aztec/bb.js` 5（版本只記在鎖定檔，對應 aztec-packages 的同名標籤；`build.mjs` 只檢查主版本，因為主版本決定證明格式，相依更新由附帶的證明測試把關），esbuild 各打包成一個 worker，並取出單執行緒的 `barretenberg.wasm.gz`（bb.js 內嵌為 data: URL，頁面的 CSP 不允許取用）。`build.mjs` 寫出 `manifest.json` 與每個檔案的 SHA-256，`node --test` 以 bb.js 產生的證明確認有效證明通過、改過公開輸入或證明的不通過，才放進 jar 的 `zk-web/`。Gradle 的 `zkWeb` 工作在 CI（或 `-Pdiw.zkWeb=require`）沒有 Node.js 時失敗，其他時候只警告並不提供瀏覽器驗證。
- CSP：`/verify` 維持 `script-src 'self'`；worker 的回應另帶 `script-src 'self' 'wasm-unsafe-eval'`，只有 worker 能編譯 WebAssembly。不需要跨來源隔離，用單執行緒版。

| 方法 | 路徑 | 說明 |
|---|---|---|
| GET | `/verify/zk/{bb6,bb5}/{verifier.js,barretenberg.wasm.gz}` | 瀏覽器驗證程式（有建置時） |
| GET | `/api/vp/sessions/{id}/proofs?token=` | 已回覆查驗的證明與驗證金鑰 |
| POST | `/api/zkpassport/sessions` | 建立 zkPassport 查驗：`disclose`（`fullname`、`nationality`、`birthdate`、`expiry_date`、`document_number`、`gender`）、`minAge`、`nationalityIn`、`issuingCountryIn`、`faceMatch`、`strict`、`faceKinds`（`platform`、`keyattest`、`self`）與 `faceApps`、`devMode`、`purpose`、`forward`（`ask`、`always`、`never`）；設定存取碼時需 `Authorization: Bearer`；原生程式庫不能驗證也沒有成員可轉交時回 503 |
| GET | `/api/zkpassport/sessions/{id}?token=` | 狀態（`connecting`、`waiting` 附 `links`、`scanned`、`generating`、`receiving`、`verifying`、`confirm` 等查驗方同意轉交（再次詢問時附 `problem`）、`done` 附結果、`rejected`、`failed`、`expired`） |
| GET | `/api/zkpassport/sessions/{id}/qr.svg?token=&link=` | 請求連結的 QR Code |
| POST | `/api/zkpassport/sessions/{id}/forward?token=` | 查驗方對轉交的回答（`{"allow":true\|false}`），只在 `confirm` 時有效 |
| POST | `/api/vp/sessions/{id}/forward?token=` | 同意轉交（`{"allow":true}`）：證明交給成員後重新檢查這次的回應，回傳新的結果 |
| GET | `/verify/age/qr.svg?request=` | 年齡證明請求的 QR Code |
| POST | `/api/zkpassport/sessions/{id}/cancel?token=` | 取消並關閉連線 |
| GET | `/api/zkpassport/sessions/{id}/proofs?token=` | 已驗證回應的證明與驗證金鑰 |

數位憑證皮夾方言（`kind` 為 `twdiw` 或 `moica`）：

| 方法 | 路徑 | 說明 |
|---|---|---|
| POST | `/api/oidvp/sessions` | 建立查驗（`kind`、`cardType`、`fields`、`purpose`），回傳 `modadigitalwallet://` 與 `openid4vp://` 連結、`links`（本錢包、官方 App、Android 指定官方 App、其他皮夾）與輪詢權杖 |
| GET | `/api/oidvp/request/{id}` | 簽章的請求物件（`oauth-authz-req+jwt`），回覆後不再提供 |
| POST | `/api/oidvp/response` | 皮夾的 `direct_post`（form），成功回 `{"code":"0"}` |
| GET | `/api/oidvp/sessions/{id}?token=` | 狀態與結果 |
| GET | `/api/oidvp/sessions/{id}/qr.svg?token=&link=` | QR Code（舊參數 `scheme` 仍可用） |

- 方言依官方查驗端（錢包 docs/research/twdiw.md 1.4、4.3 節）：裸 did:key 的 client_id、以參照傳遞的簽章請求物件、Presentation Exchange 以 `$.type` 指定卡片類型、`direct_post`、jwt_vp 內含卡片的 SD-JWT。自發卡沿用 Bonds 的 `vc+moica` 描述。數發部系統更新後未公開實作細節，由數發部提供的憑證與驗證目前不支援，有需求仍需使用官方 App。
- 檢查：持有者簽章與 `aud`、`nonce`；卡片的發卡者簽章、持有者綁定（`sub` 與 `cnf`）、效期、每個揭露都有發卡者承諾、卡片類型；發卡者需在 TWDIW 信任清單（T2 以上）才判定通過；有狀態清單時查詢撤銷狀態（逾時則註明未檢查）。自發卡以 MOICA 憑證鏈驗證，標示為持卡人自我聲明。
- 只顯示要求的欄位；官方皮夾以子字串比對選欄位，可能多送，多送的欄位不顯示也不保存。
- 查驗端身分：P-256 金鑰與其 did:key（jwk_jcs-pub），第一次啟動時產生在 `verifier_key_dir`（預設資料目錄下的 `verifier/`，權限 0600），之後沿用；`/info` 的 `verifierDid` 列出 DID。開源版官方皮夾查不到未註冊的 DID 時仍可繼續（推論新版也是如此，未實測）；要在同意畫面顯示機關名稱需向數位發展部註冊這個 DID。

兩種查驗的結果都只存在記憶體，請求到期後再保留 5 分鐘供頁面讀取，揭露的值不寫入 log。

### 3.7 行動自然人憑證簽署（`twfido`）

2026-10-25 使用者要求：SP 服務代碼與 AES 金鑰只放在服務端，避免隨 App 發佈而外洩；錢包可選用服務端、編譯時設定的 SP 或開發者手動設定。

| 方法 | 路徑 | 說明 |
|---|---|---|
| POST | `/twfido/sign` | 需 `Authorization: Bearer <權杖>`；JSON `{mode, idNumber, hint, data, timeLimit}`，回 `{sessionId, token, spTicket, environment, expiresAt}` |
| GET | `/twfido/sign/{sessionId}?token=` | `{status: pending\|done\|failed, signature, certificate, hashedIdNumber, code, reason}` |

- `mode`：`push`（推播到持有人手機上的行動自然人憑證 App）或 `app2app`（錢包以 `spTicket` 開啟官方 App；票證不含金鑰）。`data` 為 base64 的待簽位元組（CMS 時為含文件雜湊的簽署屬性，上限 8 KB，不含文件），`hint` 為顯示在官方 App 的提示（1 到 60 字），`timeLimit` 為 30 到 600 秒（預設 180）。
- 沿用錢包 `core` 的 `TwFidoClient`：向內政部要求簽署、輪詢結果，並以 SP 金鑰驗證回應的 `idp_checksum`；檢查失敗時回 `failed`。不論錢包多常輪詢，服務端最多每 3 秒問一次內政部。
- 簽章值與憑證由錢包自行驗證（簽章對應憑證、憑證連到 MOICA），服務端不參與信任判定。
- 限制：建立需存取權杖（只存 SHA-256），避免被用來對任意身分證號推播；同時請求 16、每個位址 4、每個身分證號 2（以雜湊計，不保存號碼）。
- 隱私：服務端看得到身分證號、提示與待簽位元組；三者與結果只在記憶體，到期後 2 分鐘刪除，不寫入 log，回應也不回傳身分證號。
- 環境：`twfido_environment` 為 `production`（預設）或 `uat`；兩者都需內政部核發的 SP 帳號。`/info` 的 `twfido.environment` 列出目前的環境。

### 3.8 本專案 OPRF（`oprf`）

2026-11-05 使用者決定（錢包 `docs/design/zkpassport.md` 5.5）：zkPassport 的加鹽唯一識別碼改用本專案的 OPRF，金鑰放在服務端 secret，不放進 APK（任何人都能從 APK 取出金鑰，等於沒有加鹽）。

| 方法 | 路徑 | 說明 |
|---|---|---|
| GET | `/oprf/v1/key` | `{key_id, pk: {x, y, hash}}`；`hash` 是 zkPassport 電路輸出的 `oprf_pk_hash`，查驗端以它判斷接受的金鑰 |
| POST | `/oprf/v1/evaluate` | 需 `Authorization: Bearer <權杖>`；JSON `{key_id, blinded_query: {x, y}}`，回 `{key_id, pk, response_blinded, dlog_e, dlog_s}` |

- 計算沿用錢包原生程式庫的 `oprf_evaluate`（TACEO `taceo-oprf-core`）：回應為金鑰乘以盲化點，附 Chaum-Pedersen 證明；錢包以 `/oprf/v1/key` 的公鑰核對證明，再解盲成電路的 `nullifier_secret`。zkPassport 的揭露電路已實測接受此證明。
- 服務端只看到盲化點（隨機純量乘上雜湊到曲線的私密 nullifier），看不到 nullifier、護照資料或結果；請求不寫入 log、不保存。
- 授權（第一版）：存取權杖（只存 SHA-256，`oprf_token_sha256` 未設定時沿用 `zktls_token_sha256`）加每個位址每小時 `oprf_per_address`（預設 20）、全部 `oprf_total`（預設 2000）次。第二版加入 FaceMatch 證明（本專案的金鑰證明版不需要 Play Integrity，見 3.9；尚未做），之前的識別碼在錢包與查驗端標示「未經人臉比對」。
- 金鑰：`oprf_key`（BabyJubJub 純量，`diw-server oprf-keygen` 產生，secret），`oprf_key_id`（預設 `1`）隨公鑰公開。換鑰時產生新金鑰並改 `oprf_key_id`；舊識別碼全部失效，錢包與查驗端以新公鑰雜湊為準。
- 原生程式庫要含 `oprf`；`DIW_ZK_FEATURES` 未含時 `/oprf/*` 與 `/healthz` 回 503。

### 3.9 自己的 zkPassport 證明器（`zkpassport`）

2026-11-12 使用者決定：zkPassport 的回應證明可以交給使用者自己的服務端產生，手機只負責讀晶片、連 bridge 與送出。護照資料會離開手機，所以只用於使用者自己設定（有存取權杖）的服務端，不是公開服務。

| 方法 | 路徑 | 說明 |
|---|---|---|
| POST | `/zkpassport/v1/jobs` | 需 `Authorization: Bearer <權杖>`；JSON `{sod, dg1, query, domain, scope, dev_mode, circuit_version, facematch?}`（`sod`、`dg1` 為 base64；證明日期取服務端時鐘，請求不能指定；`circuit_version` 可省略，省略時依鏈上電路註冊表最新根選擇可證明的版本，失敗退回內建版本，見錢包 docs/design/zkpassport.md 5.9），回 202 `{id}` |
| GET | `/zkpassport/v1/jobs/{id}` | 需權杖；`{state: queued\|registry\|proving, index, total, name}`，完成時 `{state: done, result: {proofs, messages, query_result}}`，失敗時 `{state: failed, code}` |
| DELETE | `/zkpassport/v1/jobs/{id}` | 需權杖；取消並刪除 |

- 證明沿用錢包 core 的 `ZkPassportProver`（官方 Rust 輸入產生與 driver，電路逐一核對 vkey 雜湊後才執行），與手機上完全相同；不需要 DG2，DG2 雜湊取自 SOD。
- 人臉比對（2026-11-15，錢包 PR #134）：請求要求 FaceMatch 時，`facematch` 帶手機已完成並簽署的比對 `{strict, app_id, chain, client_data, signature, signer_digest}`（金鑰證明版；後四項為 base64 或十六進位，缺全部四項即自我聲明版）。相機比對與簽署都在手機上，照片與人臉不離開手機；服務端只檢查大小與格式，憑證鏈由原生程式庫解析，其餘由電路證明。金鑰證明版電路依憑證鏈形狀從錢包 repo 的 release `zkpassport-facematch-v1` 下載到資料目錄的 `zkpassport-cache`，核對 `circuits.json` 的驗證金鑰雜湊後才執行。
- 晶片資料與結果只存在記憶體中的工作物件，不寫入磁碟或 log；工作識別碼為 128 位元亂數。完成或失敗的結果被讀取一次後刪除，未讀取的工作 10 分鐘後刪除。
- 一次只跑一個工作，等待中的工作最多 `zkpassport_queue`（預設 2），已完成但未讀取的結果最多 4 個，超過都回 429；工作結束時立即釋放晶片資料，取消會立即通知原生證明器。權杖只存 SHA-256，必須設定專用的 `zkpassport_token_sha256`，且不可與 `zktls_token_sha256` 相同（啟動失敗）：zkTLS 權杖可能隨分享連結給了其他錢包，護照資料只能送進擁有者自己的證明器。
- 以太坊節點由服務端設定（`zkpassport_rpc`、`zkpassport_sepolia_rpc`，未設定用錢包內建的公開節點），不接受請求指定網址。不使用 OPRF（回應時不加鹽，與手機相同）。
- 需要原生程式庫的 UltraHonk（`DIW_ZK_FEATURES` 含 `zkpdf`）與 CRS；啟動時下載 CRS 到資料目錄。缺少時 `/zkpassport/*` 與 `/healthz` 回 503。
- 資源：證明期間的記憶體高峰取決於 DSC 的簽章演算法（RSA-4096 的電路最大），1 GB 主機可能不夠；`/info` 的 `zkpassport` 只表示功能可用，不保證記憶體足夠。
- 部署建議：與給其他錢包共用的正式服務端分開，另跑一個只開 `zkpassport` 的實例（同一映像，各自一份 `server.conf`），放在記憶體較大或只在需要時啟動的主機（家用電腦、Cloud Run）。理由：正式服務端的權杖與網址會分享給他人，護照資料不應送到多人使用的主機；證明的記憶體高峰可能讓同一主機的中繼、zkTLS 與 OPRF 被系統終止；OPRF 金鑰等秘密也不必與證明器放在同一台。錢包端把證明器設成獨立的服務端項目，不沿用正式服務端的設定。

### 3.10 臨時證明器與一次性配對（`diw-server prover`）

2026-11-12 使用者提出：多數人不會設定服務端，只是在家用電腦臨時開一個證明器、在內網直接使用，也不一定會設定權杖。所以有 `diw-server prover`，以 QR Code 承載一次性的配對碼，不需要設定檔與權杖。

- 啟動：`diw-server prover [--port 8090] [--address <內網 IP>]`。不讀 `server.conf`，只開 `zkpassport`；位址自動選內網 IPv4（優先 192.168.x、10.x，略過 docker 等虛擬網卡）。`DIW_DATA_DIR`（預設 `~/.diw-server`）保存 CRS，`DIW_ZKPASSPORT_RPC`、`DIW_ZKPASSPORT_SEPOLIA_RPC`、`DIW_ZKPASSPORT_QUEUE` 照常適用。終端機印出 QR Code 與連結（不寫入 log），按 Enter 產生新的，Ctrl+C 結束時所有工作階段與工作一併消失。配對只能透過這個指令；一般部署仍用權杖（3.9）。
- TLS：Android 正式版的網路安全設定不允許對內網位址使用明文 HTTP，所以證明器以 TLS 對外。每次啟動產生新的 P-256 金鑰與自簽憑證（只在記憶體），配對碼帶憑證的 SHA-256，錢包只接受這張憑證（釘選，不看主機名稱與 CA）。TLS 前端聽所有介面，只接受私有位址的連線再轉給只聽 loopback 的服務，同時最多 16 條連線。
- 私有位址：loopback、RFC 1918、連結本地、IPv6 ULA（fc00::/7）與 100.64.0.0/10（Tailscale 等），以連線本身的位址判斷。路由器即使把埠轉發出去，網際網路上的連線也一律關閉。
- 配對碼：`diw-prover://v1?u=<https 網址>&p=<32 bytes base64url>&c=<憑證 SHA-256 base64url>`，10 分鐘內有效，用過一次即失效，新的配對碼會取代未用的舊碼。配對秘密不會在網路上傳送：
  1. 錢包 `POST /zkpassport/v1/pair` `{nonce, mac}`，`nonce` 為 16 bytes，`mac = HMAC-SHA256(p, "diw-prover pair v1" || nonce)`。
  2. 服務端核對後回 `{session, nonce: 服務端 nonce}`，配對碼作廢；雙方各自算出 `K = HMAC-SHA256(p, "diw-prover session v1" || 錢包 nonce || 服務端 nonce)`。配對碼錯誤回 401，已用過或過期回 410。
- 之後每個請求：`Authorization: DIW-Session <session>.<seal>`，`seal` 是以 K 做 AES-256-GCM 封裝的 `{n, m, p}`（遞增計數、方法、路徑，AAD `"diw-prover auth v1 <session>"`）；計數必須大於上一個，方法與路徑必須相符，所以截到的請求無法重送或改用到別的路徑。請求與回應本文為 `{sealed}`，AAD 分別為 `"<session> <n> request"` 與 `"<session> <n> response"`。TLS 之外再封裝一層，配對與工作都不依賴 TLS 才安全。
- 工作階段只在記憶體，閒置 30 分鐘或程序結束即消失；`DELETE /zkpassport/v1/pair` 由錢包主動結束。工作與 3.9 共用同一個佇列與結果規則（讀一次即刪）。
- 錢包端：掃描配對碼後把證明器當成臨時的證明位置，只保留工作階段，不存配對碼；同意畫面標示資料會送到哪個位址。工作階段失效時請使用者重新掃描。
- 發佈（`.github/workflows/prover.yml`）：原生證明程式庫只開 `zkpdf,bb5`（UltraHonk 與舊版電路用的 Barretenberg 5），Linux x86_64、Linux ARM64、Windows x86_64（在 Linux 以 llvm-mingw 交叉建置）與 macOS Apple silicon 各建一份。
  - jar：`diw-server-<版本>-all.jar`（`./gradlew uberJar`），四個平台的程式庫都在裡面，執行時依系統解開到資料目錄；需要 Java 21 以上，任何系統 `java -jar diw-server-<版本>-all.jar prover`。依賴的服務檔（`META-INF/services`）合併後才放入，Ktor 引擎與 log 才不會遺失。
  - 原生執行檔：`diw-server-<版本>-<平台>.tar.gz`（Windows 為 `.zip`），GraalVM 25 在各系統各自建置，只含該平台的程式庫；跨平台的資源樣式在 `META-INF/native-image/diw.server/diw-server-platforms`。
  - 每個系統都先以 jar、再以原生執行檔啟動證明器，`/healthz` 回 200（UltraHonk 已載入）才算通過；失敗時印出的 log 會濾掉配對連結與 QR Code。打 `v*` 標籤時附加到 `ci` 建立的 Release。
  - 傳統 Windows 主控台不顯示 ANSI 色彩，沒有 `WT_SESSION`（Windows Terminal）時改把 QR Code 寫成資料目錄中的 `pairing-code.svg` 並印出路徑（不放共用的暫存目錄），結束時刪除。

### 3.11 OpenID4VP 轉送信箱（`oid4vp`）

2026-11-15 使用者決定（錢包 P5，`docs/design/p5-verifier.md` 6.2）：手機當查驗方做線上查驗時，持卡人的回應經過服務端轉送；兩台都是 DIW 錢包且在同一個區網時也可直連，不經服務端。手機沒有固定的 https 網址，所以由服務端代收：查驗方的手機開一個工作階段，放上自己簽好的請求物件，持卡人的錢包從 `request_uri` 取得請求，把加密回應 POST 到 `response_uri`，查驗方的手機再取走回應。

| 方法 | 路徑 | 說明 |
|---|---|---|
| POST | `/oid4vp/v1/sessions` | 需 `Authorization: Bearer <權杖>`；回 201 `{id, secret, request_uri, response_uri, expires_in}` |
| PUT | `/oid4vp/v1/sessions/{id}/request` | 需 `Bearer <secret>`；本文為簽好的請求物件（最多 128 KB），回 204；再放一次會取代 |
| GET | `/oid4vp/v1/sessions/{id}/response` | 需 `Bearer <secret>`；長輪詢最多 25 秒：有回應時回 200 `{response, state, ...}` 並結束工作階段，沒有時回 204，工作階段不存在或過期回 404 |
| DELETE | `/oid4vp/v1/sessions/{id}` | 需 `Bearer <secret>`；立即結束 |
| GET、POST | `/oid4vp/v1/req/{id}` | 持卡人取得請求物件（`application/oauth-authz-req+jwt`，`request_uri_method=post` 也回同一份） |
| POST | `/oid4vp/v1/resp/{id}` | 持卡人送出回應（form，最多 4 MB），回 `{}`；只收第一份，之後回 409 |

- 路徑、大小、存活時間與長輪詢時間取自錢包 core 的 `Oid4vpMailbox`，查驗方的用戶端是 core 的 `Oid4vpMailboxClient`，兩邊一致。
- 服務端看不到揭露的內容：請求固定為 `direct_post.jwt`，回應以查驗方手機每次新產生的金鑰加密（JWE），服務端只轉存密文。請求物件由查驗方自己的金鑰簽署（X.509 或 DID），服務端不簽也不改。
- 只保留回應的 `response`、`vp_token`、`state`、`error`、`error_description`，其餘欄位丟棄。回應被取走一次即刪除；未取走的工作階段 10 分鐘後刪除。全部只在記憶體，不寫入磁碟或 log。
- 工作階段識別碼與秘密各為 32 bytes 亂數；秘密只存 SHA-256。`request_uri` 與 `response_uri` 不需權杖（持卡人的錢包不會有），靠識別碼不可猜測與只收一份回應保護。
- 限制：同時 `oid4vp_max_sessions`（預設 64）、每個位址 `oid4vp_per_address`（預設 8），請求與回應合計最多 `oid4vp_max_stored_mb`（預設 32 MB），超過回 429 或 503。開工作階段的權杖為 `oid4vp_token_sha256`，未設定時沿用 `zktls_token_sha256`（錢包只填一個權杖）。

### 3.12 Play Integrity（`play-integrity`）

2026-11-28 使用者決定（錢包 `docs/design/zkpassport.md` 5.5）：人臉比對的最高等級用 zkPassport 官方 Android 電路，但以本 App 的身分與本專案的 Play Integrity 金鑰證明，只有本錢包的查驗端接受。Cloud 專案編號、回應解密金鑰與驗證金鑰都是 secret，不進 repo、不寫進 APK。

| 方法 | 路徑 | 說明 |
|---|---|---|
| GET | `/integrity/v1/config` | 需 `Authorization: Bearer <權杖>`（公開模式不需要）；回 `{cloud_project, package_name}`，錢包以它送傳統要求 |
| POST | `/integrity/v1/decode` | 需 `Bearer <權杖>`（公開模式不需要）；JSON `{token}`，回 `{payload, signature, key}`（base64），即電路要證明的簽署內容、簽章與驗證公鑰座標 |

- 權杖為 JWE（A256KW、A256GCM）包住 JWS（ES256）。服務端以解密金鑰解開，以驗證金鑰核對 Google 的簽章；JWS 標頭必須是 `{"alg":"ES256"}`（電路以這個標頭重組簽署內容），套件名稱須相符，時間戳須在 15 分鐘內，內容最多 1024 位元組（電路欄位上限）。不符時回 400 與原因碼（`integrity_token`、`integrity_signature`、`integrity_header`、`integrity_package`、`integrity_stale`、`integrity_size`）。
- 公開的 `/info` 只列 `playIntegrity: {appId, keyHash}`：`keyHash` 是驗證公鑰的 `poseidon2_hash_packed`（電路的完整性公鑰雜湊），查驗端以它核對證明。專案編號與公鑰本身只給持權杖的錢包。
- 雜湊由原生程式庫的 `zkpassport_integrity_key_hash` 計算，只需要 `oprf` 功能，相容版即可；程式庫算不出來時啟動紀錄警告、`/healthz` 回 503，`/info` 不列 `playIntegrity`。
- 授權與限制：`play_integrity_token_sha256`（未設定時沿用 `zktls_token_sha256`）；`play_integrity_public=true` 時任何錢包免權杖使用（仍只收設定的套件，`/info` 的 `playIntegrity` 加 `"public": true`，專案編號因此公開），與信任聯盟無關；聯盟成員之間的代理見 4.2。另一台服務端設 `play_integrity_upstream=<公開模式的服務端>` 時，不放金鑰、不加入聯盟也能提供這兩個端點：先以自己的權杖或 `play_integrity_public` 與每位址上限核對錢包，再原樣轉給上游；上游 401、403、5xx 或連不上時回 502 `upstream_unavailable`；`/info` 的 `playIntegrity` 用上游的 `appId` 與 `keyHash`（保留 10 分鐘），`public` 仍是自己的設定。上游只看得到這台的位址，所以這台所有錢包共用上游的每位址上限。每個位址每小時 `play_integrity_per_address`（預設 20）、全部 `play_integrity_total`（預設 2000）次。權杖與解開的內容不寫入 log、不保存。

### 3.13 自己的 zkPDF 證明器（`zkpdf`）

2026-12-26 使用者要讓手機把 zkPDF 證明交給 Cloud Run 上的服務端。端點與錢包 repo 的 `tools/zk-prover-server` 相同，錢包不必修改；請求與回應格式是錢包 core 的 `ZkPdfRemote`。

| 方法 | 路徑 | 說明 |
|---|---|---|
| GET | `/v1/health` | 需 `Authorization: Bearer <權杖>`；`{compositions}`，這台可以產生的電路組合 |
| POST | `/v1/zkpdf/jobs` | 需權杖；`ZkPdfProveRequest` JSON，回 202 `{id}`；已有證明在跑時 429，格式錯誤 400，過大 413 |
| GET | `/v1/zkpdf/jobs/{id}` | 需權杖；`{state: queued\|running\|done\|failed\|cancelled, kind, done, total, result, reason, retryable}` |
| DELETE | `/v1/zkpdf/jobs/{id}` | 需權杖；取消執行中的工作，或刪除已完成的結果 |

- 主機看到的是要證明那一頁的內容（含沒有要揭露的欄位）與欄位的鹽值，看不到整份 PDF。錢包送出前會先確認，收到後以自己建立的敘述驗證每一段，所以主機無法讓錢包接受錯的證明。
- 權杖：`zkpdf_token_sha256`，未設定時沿用 `zkpassport_token_sha256`，因為錢包的「自架主機」只有一組網址與權杖，兩種證明共用；與 zkPassport 相同，不可是 `zktls_token_sha256` 之一。
- 啟動時下載桌面版與手機版的電路（約 200 MB，安裝後約 240 MB，含與 zkPassport 共用的 CRS）。下載期間 `/v1/health` 已列出兩種組合、工作會排隊等候，縮到 0 的主機剛啟動時錢包才不會誤判缺少電路；下載失敗後才不列，下次請求重試。
- zkPassport 與 zkPDF 證明共用一把鎖，同時只跑一個（各需數 GB 記憶體）。
- 結果留在記憶體 10 分鐘、可重複讀取：錢包輪詢時若回應遺失，下一次仍拿得到。最多留 8 個，超過先刪最舊的。請求與結果不寫入磁碟或 log。
- 不在聯盟內轉送：錢包的自架主機直接填這台的網址，zkPassport 也由它處理。

## 4. 金鑰與信任

- 簽章金鑰：P-256，用來簽查驗請求（`x5c`）與網頁證明回執。憑證鏈為自簽根加葉憑證（葉憑證的 dNSName 為 `public_url` 的主機），效期 20 年；整份存成一個 PEM（私鑰後接葉憑證與根）。
- 來源，依優先順序：
  - `signing_key_pem`：整份 PEM 放在設定或環境變數（Cloud Run 的 Secret Manager、Cloudflare 的 secret）。
  - `signing_key_file`：指定的檔案（預設 `data_dir/signing.pem`）。
  - 自動產生：檔案不存在且 `signing_generate=true`（預設）時，第一次啟動產生並寫入（權限 0600），之後沿用；磁碟不保存的平台要設 `false`，沒有金鑰時拒絕啟動。
- `diw-server keygen <檔案> <public_url>` 預先產生簽章金鑰，加 `verifier` 產生網頁查驗端金鑰（`verifier_key_pem` 或 `verifier_key_dir`）。
- 存取權杖：設定只存 SHA-256（`diw-server hash-token` 由標準輸入讀權杖，至少 16 字元），比對採固定時間比較；可列多個以便輪換。
- 金鑰、權杖與憑證從不寫入 log。

### 4.1 信任聯盟（`federation`）

- 依 OpenID Federation 1.0：`/.well-known/openid-federation` 回應以聯盟金鑰（P-256，ES256）簽署的 Entity Configuration（`typ` 為 `entity-statement+jwt`），效期 `federation_lifetime_hours`（預設 24 小時）。
- 中繼資料：`federation_entity`（`organization_name`、`homepage_uri`，當上級時加 `federation_fetch_endpoint` 與 `federation_list_endpoint`）與自訂實體類型 `diw_wallet_server`（`signing_root_sha256`、`verifier_did`、`features`、`settings_sha256`）；啟用 `verifier` 時另有標準的 `openid_credential_verifier`（`client_name`、`vp_formats_supported`、`jwks`：查驗端 DID 金鑰、X.509 葉憑證金鑰與加密金鑰）。`authority_hints` 與 `trust_marks` 由設定提供。
- 聯盟金鑰與簽章金鑰分開：`federation_key_pem`、`federation_key_file`（預設 `data_dir/federation.pem`），或依 `signing_generate` 自動產生；`diw-server federation-jwks` 印出公鑰交給上級。
- 更換金鑰（規格 11.2）：`federation_additional_key_file`／`_pem` 的金鑰與簽章金鑰一起公布在 `jwks`，但不簽章；只讀公鑰。先公布新金鑰、再對調、最後移除舊金鑰，步驟見 [configuration.md](configuration.md) 第 5 節。錢包只考慮由已確認的金鑰簽署的 Entity Configuration 所列的金鑰，採用新金鑰與移除舊金鑰都經使用者確認。
- 網頁查驗端的信任：錢包收到 X.509 或 DID 請求而其他信任來源都不認得時，解析回應網址（Digital Credentials API 為頁面來源）所屬實體的 `openid_credential_verifier`，請求由其中一把金鑰簽署才採用聯盟的信任與名稱；憑證自稱的組織名稱不採用。以 `openid_federation:<entity id>` 出示時，OpenID4VP 1.0 第 5.9.3 節規定忽略 `client_metadata`，回應要加密給聯盟中繼資料的金鑰，所以這種識別共用一把每次啟動產生的加密金鑰；其他識別照舊每個工作階段一把。
- 上級：`federation_subordinates_file`（JSON，每個下級的 `entity_id`、`jwks`、可選的 `metadata_policy`、`metadata`、`constraints`、`entity_types`），檔案修改時間改變就重新讀取。`/federation/fetch?sub=` 回應下級的 Subordinate Statement，`/federation/list` 列出下級（可依一個或多個 `entity_type` 過濾；`trust_marked`、`trust_mark_type` 要有 Trust Mark 檔，`intermediate` 要每個下級都有註記，沒有資料可判斷時依規格回 400 `unsupported_parameter`）。`diw-server federation-enroll <entity_id>` 讀取並驗證下級的 Entity Configuration，印出要加入的項目。
- 錢包端的解析沿用 `core` 的 `FederationResolver`（與 OpenID4VP 的 `openid_federation:` 查驗方相同）；測試以兩台服務端（下級與 Trust Anchor）互相解析。
- `diw_wallet_server` 另有 `shared_features`：這台服務端替聯盟成員回應的功能（`federation_share`）。

- 選用部分（設定與檔案格式見 [configuration.md](configuration.md) 5.3），沒有設定就不公布也不提供：
  - Trust Mark（`FederationTrustMarks.kt`）：每次要求都重新簽署，不保存；狀態只看設定檔目前的內容，所以撤銷立即生效，刪除等同撤銷。`exp` 一定存在。狀態端點接受現用、並存與歷史金鑰的簽章，歷史金鑰標示外洩時除外；不是自己核發的回 404。
  - 對外查詢（`FederationLookup.kt`）：resolve 端點、`trust_chain` 標頭、非下級用戶端的金鑰與自己的 Trust Mark。resolve 端點任何人都能呼叫，會連線到呼叫者指定的網址，因此每次查詢最多 40 個請求、20 秒，不跟隨重新導向，只連公開位址（設定中寫明的上級、下級、錨點與核發者例外），答案保留 5 分鐘、錯誤 1 分鐘。問到自己時直接在程式內回答，不繞回公開網址。自己不再轉問其他解析者，避免互相詢問。
  - Trust Mark 由背景取得，Entity Configuration 從不等待其他實體，兩台互相核發也不會卡住；取不到時沿用到期前的標記，每分鐘重試。
  - 用戶端驗證（`FederationClients.kt`）：`aud` 只能是自己的 Entity Identifier，效期不超過 10 分鐘，`jti` 只能用一次，其他型別的 JWT（例如 Entity Statement）不接受。驗證過的用戶端取得的 resolve 回應以它為 `aud`。

### 4.2 聯盟內的請求代理

聯盟成員除了互信，也可以替彼此回應功能。可代理的有 `play-integrity`、`oprf`（一問一答）與 `zkpassport` 證明工作、`bonds-age` 年齡查驗工作階段（重運算，有工作狀態），以及 `zk-verify`（驗算 UltraHonk 證明，一問一答）。中繼、zkTLS、網頁查驗端、行動自然人憑證與轉送信箱綁定這台服務端的簽章根、DID、SP 帳號或連線，錢包信任的是這台的金鑰，改由別台回應會對不上，所以不代理。代理用功能原本的端點（3.5、3.8、3.9、3.12），另加 `GET /federation/v1/feature/<功能>` 回應該功能在 `/info` 的區塊（`playIntegrity`、`oprf`、`zkpassport`）。

- `zk-verify`：`POST /zk/v1/verify`，內容是最多 96 個證明（`backend`、`vk`、`proof`、`publicInputs`，base64url，共 4 MB），回 `{"verified":true,"checked":<數量>}` 或 `{"verified":false,"failed":<序號>}`，無法驗算時回 503；一次只驗算一個請求，連同等待中的最多 4 個，超過時回 `busy`，記憶體用量才有上限。只有 `federation_share` 含它且原生程式庫有 Barretenberg 的成員會回應，只接受成員的簽章請求；沒有 `features` 項目，也不列在 `/info` 的功能區塊。用途是網頁查驗端（3.6）：成員只回答證明是否有效，不知道查驗的內容，也不替請求端判斷信任。
- 代理是可選的：不設定 `federation_forward`、`federation_share` 時服務端完全照原本的方式運作。
- 順序（`federation_forward_order`）：`local`（預設）時，本機有的功能直接在本機回應，只有本機沒有、本機回 5xx 或本機滿載（回 429 `busy`）時才交給聯盟，平常不產生網路傳輸；`federation` 時 Play Integrity 與 OPRF 先交給聯盟分配（見下方「分配」），沒有成員回應才確認本機有沒有這個功能。有工作狀態的 `zkpassport`、`bonds-age` 本機有啟用時先在本機處理，只有本機滿載時新工作才交給聯盟（該功能要列在 `federation_forward`）；交出去的工作之後的查詢與取消，由本機轉給建立它的成員。
- 轉出（`federation_forward`）：錢包呼叫的功能列在這裡時，服務端先以自己的規則核對錢包（該功能的權杖，`play_integrity_public`；Bonds 年齡查驗本來就開放），需要交給聯盟時依序轉給：建立該工作或工作階段的成員（依建立時回應的 `id`、`sessionId` 記住一小時，且只在它仍登錄、仍分享該功能時）、分享該功能的下級、`federation_forward_anchors`（未設定時為 `federation_authority_hints`）；前一個連不上、回 5xx、401、403 或 404（OPRF 的 `unknown_key` 除外，它照原樣回給錢包）或 429 `busy` 就換下一個，這就是替代錨點。成員都滿載時把 `busy` 回給錢包（錢包顯示忙碌，可稍後再試）；全部失敗時，本機有這個功能就自己回應並加標頭 `DIW-Federation-Fallback: local`（暫時自行回應），沒有就回 503 `federation_unavailable`。
- 有工作狀態的功能（`zkpassport`、`bonds-age`）在本機啟用時照原本的路由處理：成員的簽章請求在進入路由前驗證，驗過的請求視同擁有者的權杖，次數上限以成員與 `cid` 計算，內文在路由讀取時核對簽署的雜湊。Bonds 的 `responseUrl` 是實際處理的服務端，持有人直接送到那台。
- 分派（`federation_share`）：收到成員的代理請求時，依自己的 `federation_forward_order`：`local` 時本機有該功能就回應；沒有或滿載（或為 `federation`）而自己是上級時，在下級檔案裡找 Entity Configuration 的 `shared_features` 含有該功能、且 Entity Configuration 能以下級檔案登錄的金鑰驗證的下級，依下方「分配」的順序轉給它；都沒有時，若該功能也在自己的 `federation_forward`，再往自己的上級轉（不回給來源）。最多 3 跳。
- 負載：每個功能以 `used`／`capacity` 表示多忙，取自既有的計數：`zkpassport` 是證明中加排隊的工作數與 `zkpassport_queue` + 1，`bonds-age` 是開著的工作階段數與 `bonds_age_max_sessions`，`play-integrity`、`oprf` 是這一小時的次數與 `play_integrity_total`、`oprf_total`。暫時不能用的功能（例如 CRS 還沒裝好）`capacity` 為 0，視為滿載；經上游的 Play Integrity 只知道自己的上限；自己沒有、只轉給下級的功能是能轉到的下級加總。
- 負載的傳遞：只在成員之間。帶請求簽章的 `GET /federation/v1/capabilities` 回應多一個 `load`；成員對轉送請求的回應帶 `DIW-Federation-Load` 標頭（`typ` 為 `diw-forward-load+jwt` 的 JWS，`iss`、`aud`、`req`、`iat`、`exp`、`fea`、`lod`）；能自行回應的請求者（`cap: true`）在請求簽章帶自己的 `lod`。它不放在回應簽章裡，因為回應簽章會隨 `via` 一路送到錢包。負載保留 15 秒，過期且有兩個以上候選時才同時詢問各成員，最多等 1 秒（越下層越短）；問不到的 60 秒內不再問，視為未知。公開的能力查詢與 `/info` 不列負載，它會透露使用量；服務端每次分配記一行 log（功能、成員、負載、結果）。負載只影響先問誰，謊報最多多分到工作，結果仍要通過回應簽章。
- 分配：新的請求或工作依負載比值由低到高試，相同時輪流；負載未知的（例如還沒升級的成員）其次，滿載的最後（負載可能已過時，仍會試）。成員回 `busy` 時記為滿載並換下一個；回 `rate_limited`（同一個錢包用太多次）時直接回給錢包，否則換一台就能繞過每位址上限。所以可代理的功能把兩種 429 分開：總量或佇列用完是 `busy`，每位址用完是 `rate_limited`。工作建立後固定在建立它的成員，負載只影響新工作給誰。
- 分給自己與請求者（`federation` 順序，只限 Play Integrity 與 OPRF）：上級把請求依上述順序分給本機（有該功能時）、提出請求的成員（請求帶 `cap: true`，表示它自己也有這個功能）與分享該功能的下級。輪到提出請求的成員時，上級不轉送也不回傳結果，只回一個簽章過的指派（滿載的請求者不指派；`{"assigned": "<成員>"}`，回應簽章帶 `asg`），成員收到後直接在本機回應，省去來回傳輸；中繼的成員被上級指派時同樣在本機回應。
- 請求簽章：每次轉送都帶 `DIW-Federation-Request` 標頭，是以聯盟金鑰簽的 JWS（`typ` 為 `diw-forward+jwt`），內容 `iss`（轉送者）、`aud`（收件者的 Entity Identifier）、`iat`、`exp`（60 秒）、`jti`、`htm`、`htu`（路徑）、`bsh`（內文 SHA-256，base64url）、`hop`、`cid`。收件者只接受登錄在自己下級檔案的成員（用檔案裡的金鑰）與自己的上級（讀取並驗證其 Entity Configuration），核對對象、時間、方法、路徑與內文，`jti` 只能用一次。
- 回應簽章：可代理功能的每個回應都帶 `DIW-Federation-Response` 標頭，是以回應者聯盟金鑰簽的 JWS（`typ` 為 `diw-forward-answer+jwt`），內容 `iss`、`iat`、`exp`（60 秒）、`htm`、`htu`、`sts`（狀態碼）、`bsh`（回應內文 SHA-256）、`src`（實際產生結果的成員）；回應成員的請求時另有 `aud`（請求者）與 `req`（請求的 `jti`），指派時有 `asg`。轉交其他成員的結果時，先以該成員的金鑰（下級檔案登錄的或上級 Entity Configuration 的）驗證它的回應簽章、對象、`req`、狀態碼與內文雜湊，驗過才重新以自己的金鑰簽署，並在 `via` 附上原本的回應簽章；結果來自自己的下級時，再附上自己對該下級的 Subordinate Statement（`via.statement`），收件者可以用上級的金鑰驗證聲明、再用聲明裡的金鑰驗證下級的原始簽章，一路核對到產生結果的成員。簽章不對或缺少簽章的回應視同沒有回應，換下一個成員。錢包設定的服務端回給錢包的結果同樣重新簽署（沒有 `aud`），錢包可用它 `/.well-known/openid-federation` 的金鑰核對。
- 次數上限：收件者以 `federation:<轉送者>:<cid>` 計算該功能原本的每位址上限；`cid` 是第一個服務端以自己的 Entity Identifier 與錢包位址算出的雜湊前 16 位元組，回應的成員看不到錢包的位址。
- 聯盟總能力：`GET /federation/v1/capabilities` 公開回應這台替其他成員回應的功能（`entity_id`、`features` = `federation_share` 中本機有、下級分享，或在 `federation_forward` 中由上級提供的功能），上級的能力最多往上查 3 層，保留 10 分鐘。`/info` 的 `federation` 另有 `forwardOrder` 與 `capabilities`：`local`（本機可代理的功能）、`available`（錢包經這台可用的功能）、`shared`（替其他成員回應的功能）、`total`（本機與能連到的成員合計）、`members`（每個下級與上級的 `entityId`、`role`、`features`）。
- `/info`：往上轉的功能以上級回應的區塊為準（所有成員公布同一把 OPRF 公鑰與 Play Integrity 金鑰雜湊），取不到時用本機的；有區塊才列入 `features`。`playIntegrity.public` 永遠是這台服務端自己的設定。區塊保留 10 分鐘。
- 暫時自行回應只在本機設定了同一個功能時發生，回應用的是本機的金鑰：Play Integrity 必須是同一個 App 的金鑰才解得開；OPRF 要放同一把 `oprf_key`，否則加鹽識別碼會不同。
- 與 Play Integrity 公開模式（3.12）互不相干：公開模式讓任何錢包直接用，代理讓聯盟成員的錢包經自己的服務端用。

## 5. 部署

操作步驟見 [deploy.md](deploy.md)，各功能的設定見 [configuration.md](configuration.md)；本節只寫設計與理由。

自架主機時 TLS 由 Caddy 自動處理：自動申請與更新 Let's Encrypt 憑證、自動轉址 HTTPS、代理 WebSocket。不需要互動式 console。部署方式有四種：容器、不用容器、Cloud Run、Cloudflare Containers。

### 5.1 容器（建議）

- CI 建出映像 `ghcr.io/<owner>/diw-wallet-server:<version>`：Ubuntu 24.04 基底，內含 jlink 精簡的 Java 21 執行環境與原生程式庫，以非 root 使用者執行，`DIW_PLATFORM=container`。目前只有 amd64：錢包的原生程式庫只提供 linux-x86_64。
- 映像建置時跑一次服務產生 AppCDS 類別快取（`JDK_JAVA_OPTIONS=-XX:SharedArchiveFile=...`）。實測從啟動到 `/healthz` 可回應由 1.5 秒降為 0.8 秒，啟動後 RSS 由 153 MB 降為 103 MB（4 核心開發機，只開中繼）。
- `compose.yaml` 包含 `server` 與 `caddy` 兩個服務，兩者都以 `env_file` 讀 `./server.conf`（Caddy 只用 `DIW_PUBLIC_URL` 與 `DIW_ACME_EMAIL`）；`restart: unless-stopped`、`healthcheck` 打 `/healthz`、資料目錄與 Caddy 憑證目錄各用一個 volume、只對外開 80 與 443。`.env` 只剩映像版本、記憶體上限與 `JAVA_OPTS`。

### 5.2 不用容器

- Release 附 `diw-server-<version>.tar`（`./gradlew distTar`）：jlink 精簡的 Java 21（`runtime/`，含 CDS 基礎快取）、程式 jar、原生程式庫與 `deploy/` 下所有範例。在 x86_64 Linux 建置時，發行檔（`installDist`、`distTar`）一律包含 `runtime/`，映像也直接取用；啟動腳本在未設 `JAVA_HOME` 時使用 `runtime/`。其他平台建置時不附執行環境。
- systemd 範例以 `-XX:+AutoCreateSharedArchive` 在資料目錄建立類別快取，升級後自動重建。設定讀 `/etc/diw-server/server.conf`，Caddy 以 `EnvironmentFile` 讀同一份。
- 以 systemd 管理：`Restart=on-failure`、`MemoryMax`、`DynamicUser`、`StateDirectory`、`ConfigurationDirectory`，log 寫進 journald。

### 5.3 Cloud Run

- 用同一個映像，以 `deploy/cloudrun/service.yaml` 部署，`DIW_PLATFORM=cloudrun`；只做聯盟重運算的執行個體用 `deploy/cloudrun/compute.yaml`（證明在回應之後於背景執行，所以 CPU 不可在請求之間收回）。Cloud Run 終止 TLS，不需要 Caddy。
- 設定：整份 `server.conf` 存成 Secret Manager 的 `diw-server-conf`，掛載為 `/etc/diw-server/server.conf`。金鑰以 `DIW_SIGNING_KEY_PEM=...`（一行，`\n` 表示換行）寫在檔內。
- 平台以 `PORT` 告知監聽連接埠；設定檔與 `DIW_LISTEN_PORT` 都未指定時才採用。
- 執行個體上限 1：中繼與查驗工作階段都在記憶體中，兩端必須連到同一個執行個體。下限 0，閒置不計費。請求逾時 3600 秒（平台上限），涵蓋中繼房間的 15 分鐘。
- 平台預設：監聽 `0.0.0.0`、`trust_forwarded=true`（容器只能經由 Google 前端連入）、資料目錄 `/tmp/diw-server`（記憶體檔案系統，重啟即消失）、`signing_generate=false`（否則每次冷啟動都換鑰）。
- 記憶體上限 1 GiB、`-Xmx384m`，涵蓋一次 zkTLS 查驗。映像經 Artifact Registry 遠端存放區代理 ghcr.io。

### 5.4 Cloudflare Containers

- 用同一個映像，`DIW_PLATFORM=cloudflare`。`deploy/cloudflare/` 的 Worker 把每個請求轉到名為 `main` 的單一容器執行個體（Durable Object 加 `@cloudflare/containers`，`max_instances` 為 1），WebSocket 直接轉送。
- 設定：整份 `server.conf` 存成 secret `SERVER_CONF`，Worker 以 `DIW_CONFIG_TEXT` 交給容器；名為 `DIW_<鍵>` 的 var 或 secret 原樣傳入，覆寫檔內設定。
- Worker 以 `CF-Connecting-IP` 覆寫 `X-Forwarded-For`（不附加，避免用戶端自選位址），平台預設 `trust_forwarded=true`。
- 磁碟不保存：平台預設 `signing_generate=false`、資料目錄 `/tmp/diw-server`；金鑰寫在設定中；版型包每次冷啟動重新下載。
- 執行個體類型預設 `standard-1`（4 GiB、1/2 vCPU），只開中繼可用 `basic`。閒置 `SLEEP_AFTER`（預設 20 分鐘）後休眠。
- 費用：Workers Paid 每月 5 美元，含 25 GiB-小時記憶體與 375 vCPU-分鐘，休眠時不計。
- 純 Workers（不用容器）不能執行 JVM 與原生程式庫；以 Durable Object 重寫中繼的方案已放棄（2026-10-25 使用者決定）。

### 5.5 設定

2026-11-05 起，手動安裝與所有映像讀同一份設定（使用者要求「手動配置與所有鏡像所配置的內容應完全一致」）：

- 所有設定列在 `ConfigKeys.kt`（名稱、預設值、說明、是否秘密、是否部署相關）。解析、`diw-server config-template`（產生 `deploy/server.conf.example`）與各部署檔都以它為準；測試檢查範本與程式一致、範本可解析、各部署檔只用已知的 `DIW_` 鍵、各映像與服務檔只設定 `DIW_PLATFORM` 而不設服務設定。
- 格式：每行 `DIW_<鍵>=值`（也接受小寫 `key=value`、`export `、引號與 `#` 註解），同時是 systemd EnvironmentFile、compose `env_file`、Cloud Run 掛載的 Secret 與 Cloudflare 的 secret。設定檔中的未知鍵會讓程式拒絕啟動。
- 來源優先順序：平台預設（`DIW_PLATFORM`：`host`、`container`、`compose`、`cloudrun`、`cloudflare`，只影響 `listen_host`、`data_dir`、`trust_forwarded`、`signing_generate`）、設定內容（`DIW_CONFIG_TEXT`，否則 `DIW_CONFIG` 指定的檔案或 `/etc/diw-server/server.conf`）、環境變數 `DIW_<鍵>`，最後 `PORT`（只在未設定 `listen_port` 時）。
- 設定摘要：`settingsSha256` 是所有非部署、非秘密設定的實際值（含預設值）的 SHA-256，出現在 `/info`、啟動紀錄與 `diw-server config`。同一份設定部署到不同平台，摘要相同。
- 各鍵的說明與預設值見 `deploy/server.conf.example`（由程式產生，不另外維護表格）。
- 舊版設定檔升級（2026-12-18，使用者要求升級後不必重新設定、範本註解保留）：`ConfigUpgrade.kt` 以目前的範本版面重寫舊檔。值照原文保留；舊檔沒提到的鍵以註解列出；使用者註解掛在它下面的那個鍵上；範本自己的行（檔頭、分組標題、與目前說明相同的行，以及在範本版面的檔案中、與該鍵說明字詞重疊至少一半的那一行）換成新版；不讀的行註解後移到最後一節。結果可重複套用而不再變化，所以能在每次啟動前執行。鍵改名記在 `ConfigKeys.renamed`，讀取與升級都接受舊名稱。
- 何時改寫：啟動時（`config_upgrade=auto`，部署相關鍵，不進摘要）在程式能寫入檔案與目錄時改寫並留下 `.bak`；systemd 的服務沒有 `/etc` 寫入權限，由服務檔的 `ExecStartPre=-+... config-upgrade --auto` 以 root 執行；compose 與雲端平台的服務看不到檔案，只能手動執行指令（雲端平台以 `config-upgrade -` 轉換）。檔案含未知鍵時啟動不自動改寫，維持「未知鍵拒絕啟動」，以免打錯字被默默註解掉。

### 5.6 原生執行檔（實驗）

- GraalVM native-image（`org.graalvm.buildtools.native` 0.10.6，`./gradlew nativeCompile`），需 GraalVM 25：21.0.2 編譯 Kotlin 協程時出現 `Frame states being merged are incompatible`。參數：`--no-fallback`、`-march=compatibility`、`--enable-url-protocols=http,https`、`-Dfile.encoding=UTF-8`、`-H:IncludeLocales=en,zh`、`-H:+AddAllCharsets`（JNA 啟動時依 `native.encoding` 取字元集，Windows 是 Cp1252 等代碼頁；映像沒收入時會印出 `UnsupportedCharsetException` 警告並改用 UTF-8）。
- 反射、資源（含 `zk/native/linux-x86_64/libdiw_zk.so`）、JNI 與序列化設定由 tracing agent 跑完整測試產生（`tools/native-metadata.sh`），`tools/filter-native-metadata.py` 去掉只屬於測試的項目。UniFFI 綁定（JNA 回呼介面、結構、程式庫代理）例外：agent 只錄到測試走到的回呼，所以改用錢包 core jar 內從綁定產生的 `META-INF/native-image/diw-wallet/core/reachability-metadata.json`，本服務端的設定不收錄綁定。
- 原生程式庫（tlsn）照常以 JNA 從資源解壓後載入；`./gradlew test -Pdiw.nativeServer=build/native/nativeCompile/diw-server` 讓 zkTLS 端對端測試改對原生執行檔執行（持有人在測試 JVM，服務端是原生程序），已通過。
- 實測（只開中繼，4 核心開發機）：啟動到 `/healthz` 可回應約 0.17 秒，RSS 約 79 MB；執行檔約 95 MB。
- 發佈：Release 的 `diw-server-<version>-native` 與映像 `<version>-native`（`Dockerfile.native`）。JVM 版仍是預設；原生版的設定、資料目錄與指令都相同，可隨時切換。

## 6. 1 GB 主機的資源配置

- JVM：`-Xmx256m -XX:+UseSerialGC -XX:MaxMetaspaceSize=128m`。S1 只開中繼時，閒置 RSS 實測約 144 MB。
- zkTLS 查驗同時只跑 1 個（可設定），其餘排隊或回 503。
- 建議加 1 GB swap。
- 已測：主機與持有人在同一個測試 JVM 完成一次真實的 TLSNotary 查驗，程序峰值 RSS（VmHWM）約 345 MB，耗時約 3 秒（4 核心）。主機單獨的峰值應更低，為推論。
- 未測：在 `MemoryMax=900M` 的 cgroup 中以容器為主機跑完整的持有人查驗流程。部署驗收時執行並記錄峰值；超出時降低工作階段上限，或只開中繼。

## 7. 隱私與安全

- 中繼與 OpenID4VP 轉送信箱只轉送密文。查驗主機只看到持有人揭露的回應片段，與錢包內查驗方看到的相同。查詢輸入（證號、驗證碼、cookie）不會出現在主機。
- 不保存逐字紀錄與查驗結果；工作階段過期即刪除。
- log 不含請求內容、揭露值、權杖與 IP 以外的識別資料。
- 依賴更新：Dependabot 或 Renovate；映像以 digest 釘選基底。

## 8. 里程碑與驗收

| 里程碑 | 內容 | 驗收 |
|---|---|---|
| S1 | repo 骨架、submodule、Gradle、中繼、健康檢查、Dockerfile、compose、systemd 範例 | 錢包的 relay 測試對容器通過；`compose up` 後 `/healthz` 為 200 |
| S2 | zkTLS 查驗主機與回執、存取權杖、金鑰管理；錢包加權杖設定 | 錢包 e2e 以容器為主機完成主動網頁證明；900 MB cgroup 內通過並記錄峰值 |
| S3 | CI 映像、release tarball、部署文件（含 Cloud Run） | 在乾淨 VPS 依文件部署，Caddy 取得憑證，手機可連線；Cloud Run 部署後手機可連線 |
| S4 | zkPDF 證明器 | 在大記憶體主機產生證明，手機驗證後使用 |
| TWFIDO SP | 行動自然人憑證的 SP 金鑰只放在服務端（錢包可選用服務端、編譯時設定的 SP 或手動設定） | 手機透過服務端推播簽署並自行驗證簽章與 MOICA 憑證鏈（需內政部 SP 帳號，由持有帳號者執行） |

各里程碑的完成情形與待驗收項目見 [STATUS.md](STATUS.md)。

## 9. 之後的方向

- Native 化：Kotlin/Native 不可行（錢包 `core` 依賴 Multipaz JVM、BouncyCastle、JNA）。GraalVM native-image 已可用（5.6，實驗）；實機部署穩定後再考慮改為預設映像。
