# 功能與設定

性質：現行。每個功能做什麼、要設哪些值、哪些值是 secret。部署步驟見 [deploy.md](deploy.md)；介面與理由見 [DESIGN.md](DESIGN.md)；各功能的完成與驗收狀態見 [STATUS.md](STATUS.md)。所有設定鍵的說明與預設值以 [deploy/server.conf.example](../deploy/server.conf.example) 為準（由程式產生）。

## 1. 一覽

`DIW_FEATURES` 以逗號列出要開的功能，預設只有 `relay`。

| 功能（`features` 的值） | 端點 | 必填設定 | 只放 secret 的值 | 存取權杖 | 原生程式庫 | 1 GB 主機 |
|---|---|---|---|---|---|---|
| `relay` | `/zktls/relay/{room}` | `DIW_PUBLIC_URL` | 無 | 不需要 | 不需要 | 可 |
| `zktls` | `/zktls/*` | `DIW_ZKTLS_TOKEN_SHA256` | 簽章金鑰（`signing.pem` 或 `DIW_SIGNING_KEY_PEM`） | 需要 | `tlsn`（相容版有） | 可，一次一個查驗 |
| `bonds-age` | `/api/zkp/*` | 無 | 無 | 不需要 | 只有 `DIW_BONDS_AGE_VERIFY=true` 時 | 轉送可，主機驗證不可 |
| `verifier` | `/verify`、`/api/oidvp/*`、`/api/vp/*`（`verifier_zk` 時加 `/api/zkpassport/*`、`/verify/zk/*`） | `verifier_zk` 時需要 | 查驗端金鑰與憑證；可選的 `DIW_VERIFIER_ACCESS_TOKEN`、`DIW_VERIFIER_ANCHORS_FILE`、`DIW_VERIFIER_ZK` | 可選存取碼 | 不需要 | 可 |
| `twfido` | `/twfido/sign` | `DIW_TWFIDO_SERVICE_ID` | `DIW_TWFIDO_AES_KEY` | 需要 | 不需要 | 可 |
| `federation` | `/.well-known/openid-federation` | 無 | 聯盟金鑰（`federation.pem` 或 `DIW_FEDERATION_KEY_PEM`） | 不需要 | 不需要 | 可 |
| `oprf` | `/oprf/v1/*` | 無 | `DIW_OPRF_KEY` | 需要 | `oprf`（相容版有） | 可 |
| `play-integrity` | `/integrity/v1/*` | 無 | `DIW_PLAY_INTEGRITY_CLOUD_PROJECT`、`DIW_PLAY_INTEGRITY_DECRYPTION_KEY`、`DIW_PLAY_INTEGRITY_VERIFICATION_KEY` | 需要 | `oprf`（相容版有） | 可 |
| `oid4vp` | `/oid4vp/v1/*` | 無 | 無 | 需要 | 不需要 | 可 |
| `zkpassport` | `/zkpassport/v1/jobs` | `DIW_ZKPASSPORT_TOKEN_SHA256`（不可沿用 zkTLS 權杖） | 無 | 專用權杖 | `zkpdf`（只有完整版） | 不保證，建議另一台 |

- 存取權杖只存 SHA-256；除了 `zkpassport`，各功能自己的 `*_TOKEN_SHA256` 未設定時都沿用 `DIW_ZKTLS_TOKEN_SHA256`，錢包只要填一個權杖。
- 「只放 secret 的值」寫在權限 0600 的 `server.conf`，或 Cloud Run 的 Secret Manager、Cloudflare 的 secret；不要提交、不要貼到對話或 issue。`diw-server config` 與 `/info` 都只顯示 `<set>`。
- 需要原生程式庫的功能，程式庫缺少對應後端時服務照常啟動，但 `/healthz` 回 503，`diw-server native-check` 會說明原因。

## 2. 常見組合

`deploy/examples/` 有可以直接改的範例，秘密欄位留空並註明怎麼產生：

| 範例 | 功能 | 用途 |
|---|---|---|
| [small-host.conf](../deploy/examples/small-host.conf) | `relay,zktls,oprf,play-integrity,oid4vp` | 1 GB VPS：錢包需要的公開服務全部放一台；原生程式庫用相容版也可以 |
| [own-prover.conf](../deploy/examples/own-prover.conf) | `zkpassport` | 另一台記憶體較大的主機，只替自己的錢包產生 zkPassport 證明 |

## 3. 各功能

- **中繼**（`/zktls/relay/{room}`）：讓不在同一網路的兩個裝置連線。只轉送端對端加密的資料，不儲存任何內容。
- **zkTLS 查驗主機**（`/zktls/*`，`features` 加 `zktls`）：以 TLSNotary 的 proxy 模式查驗持有人對政府查驗頁的網頁證明，並簽發網頁證明回執。只查驗已安裝簽章版型包中的頁面；建立查驗需要存取權杖，主機只存權杖的 SHA-256。簽章金鑰的根憑證指紋列在 `/info`，錢包加入服務端時讓使用者比對後加入信任。
- **Bonds 年齡查驗主機**（`/api/zkp/*`，可選，`features` 加 `bonds-age`）：與 Bonds 查驗網站相同的 API。預設只轉送證明包，由查驗方的手機驗證；設 `bonds_age_verify=true` 時改在主機驗證（需較大記憶體，不適合 1 GB 主機）；主機驗證會下載 zkID 6.0.0（本錢包預設）與 Bonds 相容 zkID 5.0.0 兩版的驗證金鑰（各約 0.4 GB 磁碟空間），兩版證明都能驗，收到 Bonds 相容版時在查驗狀態加註提示。
- **網頁查驗端**（`/verify`，可選，`features` 加 `verifier`）：查驗方選擇錢包支援的任一種證件（歐盟 PID、行動駕照、Photo ID、護照與文件衍生憑證、Bonds 的 MyData 問答（戶籍、所得、勞保）、W3C VC、數位憑證皮夾卡片、自然人憑證自發卡或自訂 DCQL），持卡人可掃描 QR Code、在同一台裝置直接開啟本錢包或證件的官方 App，或透過瀏覽器的數位憑證 API 出示，頁面顯示判定與揭露的欄位。可設 `verifier_access_token` 限制只有知道存取碼的人能建立查驗；`verifier_anchors_file` 可加入額外信任的發證者根憑證（PEM，如測試用 PID 發證者）。數位憑證 API 需要 HTTPS 的 `public_url`，回應綁定其 origin。設 `verifier_zk=true` 時，伺服器以原生程式庫（需含 UltraHonk 的完整版）驗證文件衍生憑證的 zkPDF 證明，頁面多一個 zkPassport 零知識護照證明的選項，結果中有證明時查驗方可選擇在瀏覽器以 WebAssembly 再驗一次（第一次啟動會下載數 KB 的 zkPDF 驗證金鑰）；不設時網頁查驗端不載入原生程式庫。
- **行動自然人憑證簽署**（`/twfido/sign`，可選，`features` 加 `twfido`）：以這台服務端的 SP 帳號向內政部要求行動自然人憑證簽署，SP 金鑰只放在服務端，不必放進 App。需要內政部核發的 SP 帳號；建立簽署需要存取權杖，避免被用來對任意身分證號推播。服務端看得到身分證號與要簽的位元組（不含文件），只放在記憶體、不寫入 log；簽章由錢包自行驗證。
- **信任聯盟**（`/.well-known/openid-federation`，可選，`features` 加 `federation`）：以 OpenID Federation 1.0 發佈這台服務端的 Entity Configuration，在 `diw_wallet_server` 中繼資料中列出簽章根憑證指紋、網頁查驗端 DID、功能與設定摘要。錢包信任該聯盟的 Trust Anchor 時，加入服務端就不必再逐字比對指紋。設定 `federation_subordinates_file` 時，這台服務端也能當上級（Intermediate 或 Trust Anchor），提供 `/federation/fetch` 與 `/federation/list`。
- **本專案 OPRF**（`/oprf/v1/*`，可選，`features` 加 `oprf`）：錢包以 zkPassport 電路產生「加鹽唯一識別碼」時使用的單一金鑰 OPRF（錢包 `docs/design/zkpassport.md` 5.5）。服務端只看到盲化後的點，看不到護照資料或私密 nullifier；金鑰只放在 secret，公鑰列在 `/oprf/v1/key` 與 `/info`。回答需要存取權杖，每個位址每小時有次數上限。需要含 `oprf` 的原生程式庫（錢包原生建置的 `zkpdf` 會一併開啟），否則 `/healthz` 回 503。
- **Play Integrity**（`/integrity/v1/*`，可選，`features` 加 `play-integrity`）：錢包回應要求「平台完整性」人臉比對的 zkPassport 請求時，以 zkPassport 的官方 Android 電路證明 App 與裝置的 Play Integrity 結果（錢包 `docs/design/zkpassport.md` 5.5）。錢包以存取權杖從 `/integrity/v1/config` 取得 Cloud 專案編號、向 Google 要求綁定聲明的權杖，再交給 `/integrity/v1/decode` 解開（A256KW、A256GCM）並驗證 Google 的 ES256 簽章、套件名稱與時間。專案編號與兩把金鑰只放在 secret；`/info` 只列出套件名稱與驗證金鑰的雜湊（`playIntegrity.keyHash`），本錢包的查驗端以它核對。需要含 `oprf` 的原生程式庫算雜湊（相容版也有），否則 `/healthz` 回 503。
- **自己的 zkPassport 證明器**（`/zkpassport/v1/jobs`，可選，`features` 加 `zkpassport`）：手機較慢或記憶體不足時，錢包把護照晶片的 SOD 與 DG1（不含照片 DG2）送到使用者自己的服務端產生 zkPassport 回應證明，再由手機送出。只接受持有專用權杖的請求（`zkpassport_token_sha256`，不沿用也不可等於可能分享出去的 zkTLS 權杖）；晶片資料與結果只放在記憶體，結果讀取一次即刪除，未讀取的 10 分鐘後刪除。一次證明一個，需要含 `zkpdf` 的原生程式庫（UltraHonk），否則 `/healthz` 回 503；記憶體高峰視護照簽章演算法而定，1 GB 主機可能不夠。建議與分享給他人的正式服務端分開，另跑一個只開 `zkpassport` 的實例。
- **臨時證明器**（`diw-server prover`）：不需設定檔與權杖，在家用電腦執行後印出一次性的 QR Code，錢包掃描即可在同一個內網使用上面的證明器。只回應內網位址，以每次啟動新產生、由配對碼釘選的憑證走 TLS（手機正式版不允許內網明文 HTTP），配對碼用過一次即失效，之後的請求另以配對時導出的金鑰封裝並防止重送；關閉程式即結束。
- **OpenID4VP 轉送信箱**（`/oid4vp/v1/*`，可選，`features` 加 `oid4vp`）：手機當查驗方做線上查驗時，代收持卡人錢包取得請求與送出回應的網址。回應是以查驗方手機的金鑰加密的 JWE，服務端只轉存密文；回應被取走一次即刪除，未取走的 10 分鐘後刪除，全部只在記憶體。開工作階段需要存取權杖（`DIW_OID4VP_TOKEN_SHA256`，未設定時沿用 `DIW_ZKTLS_TOKEN_SHA256`）。
- **健康檢查**（`/healthz`）與**版本資訊**（`/info`，含設定摘要 `settingsSha256`）。

沒有 zkPDF 證明器：錢包的「送到自架主機產生」用的是錢包 repo 的 `tools/zk-prover-server`。

## 4. 金鑰與權杖

- 簽章金鑰（`zktls`）：簽查驗請求與網頁證明回執。自架主機第一次啟動時自動產生在 `data_dir/signing.pem`（權限 0600），之後沿用；也可以 `diw-server keygen <檔案> <對外網址>` 預先產生，再以 `DIW_SIGNING_KEY_FILE` 指定，或把整份 PEM 放進 `DIW_SIGNING_KEY_PEM`（Cloud Run 與 Cloudflare 用這個）。
- 換鑰會讓根憑證指紋改變，所有錢包都要重新確認信任，請備份 `signing.pem`。
- 存取權杖：設定只存 SHA-256（`DIW_ZKTLS_TOKEN_SHA256`，可用逗號列多個，方便輪換）。權杖本身交給要使用這台主機的人，填進錢包，或由錢包「分享設定」時勾選一併分享。
- 行動自然人憑證 SP（`twfido`）：`DIW_TWFIDO_SERVICE_ID` 與 `DIW_TWFIDO_AES_KEY`（內政部核發，AES 金鑰為 base64 的 32 位元組）、`DIW_TWFIDO_TOKEN_SHA256`（未設定時沿用 `DIW_ZKTLS_TOKEN_SHA256`；錢包只填一個權杖，兩者都要含錢包用的那個），測試帳號另設 `DIW_TWFIDO_ENVIRONMENT=uat`。AES 金鑰和其他秘密一樣只放在權限 0600 的 `server.conf`（或平台的 secret）。
- OPRF 金鑰（`oprf`）：`diw-server oprf-keygen` 印出新金鑰（`DIW_OPRF_KEY=0x…`，有原生 OPRF 時一併印出公鑰），和其他秘密一樣只放在權限 0600 的 `server.conf`（或平台的 secret）。`DIW_OPRF_TOKEN_SHA256` 未設定時沿用 `DIW_ZKTLS_TOKEN_SHA256`。換鑰時改 `DIW_OPRF_KEY_ID`；換鑰後所有加鹽識別碼都會改變，舊的不再對得上。
- Play Integrity（`play-integrity`）：在 Play Console「Play Integrity API」的傳統要求選擇自行管理回應加密金鑰，下載後把解密金鑰與驗證金鑰（都是 base64）及連結的 Cloud 專案編號設為 `DIW_PLAY_INTEGRITY_DECRYPTION_KEY`、`DIW_PLAY_INTEGRITY_VERIFICATION_KEY`、`DIW_PLAY_INTEGRITY_CLOUD_PROJECT`（步驟見錢包 `docs/google-play.md` 3.2）。三個值都只放 secret，不要提交；套件名稱不是 `diw.wallet.app` 時設 `DIW_PLAY_INTEGRITY_PACKAGE`。`DIW_PLAY_INTEGRITY_TOKEN_SHA256` 未設定時沿用 `DIW_ZKTLS_TOKEN_SHA256`。
- 網頁查驗端（`verifier`）：DID 金鑰在 `verifier_key_dir/verifier-key.pem`；標準查驗用的 X.509 金鑰與憑證預設就是 zkTLS 的簽章金鑰（啟用 `zktls` 時），錢包加入信任後標準查驗也顯示 T2；沒有 zkTLS 時在 `verifier_key_dir/x509.pem`（SAN 為 `public_url` 的主機名，`signing_generate=false` 時每次啟動另產生），這時 `/info` 的 `signing` 列出它的根憑證供錢包比對。也可以 `diw-server keygen <檔案> <對外網址>` 產生後把 PEM 放進 `DIW_VERIFIER_X509_PEM`（優先於上述兩者；與 zkTLS 的根不同時，錢包要另外信任它）。換鑰會改變 `x509_hash` 的 client_id 與頁尾的根憑證指紋。
- 金鑰、權杖與憑證從不寫入 log。

## 5. 信任聯盟（OpenID Federation）

1. 產生聯盟金鑰：自架主機在 `features` 加 `federation` 後會自動產生 `data_dir/federation.pem`；不保存磁碟的平台用 `keygen <檔案> <對外網址> federation` 產生，放進 `DIW_FEDERATION_KEY_PEM`。
2. 設定 `DIW_FEDERATION_AUTHORITY_HINTS` 為上級（Trust Anchor 或 Intermediate）的 Entity Identifier；上級核發的 Trust Mark 放進 `DIW_FEDERATION_TRUST_MARKS`。
3. 把 `diw-server federation-jwks` 印出的公鑰交給上級登錄。
4. 自己當上級：準備 `federation_subordinates_file`（JSON：`{"subordinates":[{"entity_id":..., "jwks":{...}, "entity_types":[...]}]}`），每個下級可用 `diw-server federation-enroll <entity_id>` 讀取並檢查其 Entity Configuration，印出要加入的項目；加入前請和下級的業者比對金鑰指紋。檔案修改後不必重啟。
5. 在錢包「信任錨點」頁的「OpenID Federation 信任錨點」加入 Trust Anchor 後，加入這台服務端時，錢包會解析信任鏈，確認聯盟登錄的根憑證指紋與網頁查驗端 DID 和服務端回報的相同，就不必逐字比對；不同時拒絕信任。

## 6. 錢包端

在錢包設定的「零知識證明」頁的「正式服務端」填入 `https://<你的網域>`，同一個網址用於中繼、zkTLS 查驗主機與年齡查驗主機。啟用 `zktls` 時：

1. 填入存取權杖並儲存。
2. 按「加入信任」，把畫面上的 SHA-256 與 `/info` 的 `signing.rootSha256`（或部署時 `keygen` 印出的值）逐字比對，相符再確認。之後這台主機簽的查驗請求與回執會以使用者匯入（T2）顯示；啟用 `verifier` 時，網頁查驗端的 DID 也一併加入信任，出示時顯示為使用者信任（T2）。服務端在信任聯盟中時，錢包會自動確認，不必比對。

其他人要用同一台服務端時，按「分享設定」顯示 QR Code 或複製 `diw-server://` 連結，對方掃描或貼上即可匯入；指紋隨設定一起分享，對方匯入時錢包會和服務端實際的根憑證比對，存取權杖只在勾選時才包含。

兩個錢包之間只需要一方有服務端：

- 網站查驗：出示方在同意畫面按「顯示我的服務端 QR Code」，查驗方在等待畫面按「使用對方的服務端」掃描，查驗方會改在對方服務端的中繼開房間。兩方都有服務端時，查驗方在兩台都開房間，出示方依「雙方都有服務端時」的選擇（優先自己、優先對方、只用自己）挑一台。
- 年齡查驗：查驗方沒有服務端時，同樣可掃描對方分享的服務端，請求改經對方的服務端轉送。
- 對方的服務端只用在這一次查驗，不會加入信任或儲存。

啟用 `oid4vp` 時，錢包的「查驗」頁做線上查驗會在這台服務端開轉送信箱，持卡人掃描的 QR Code 指向這台服務端；兩台手機在同一個區網時也可改用區網直連，不經服務端。

啟用 `twfido` 時，錢包以行動自然人憑證簽署時可選「正式服務端的 SP」（設定了正式服務端時為預設），使用同一個存取權杖。
