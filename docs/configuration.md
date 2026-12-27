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
| `zkpdf` | `/v1/zkpdf/jobs`、`/v1/health` | `DIW_ZKPDF_TOKEN_SHA256` 或 `DIW_ZKPASSPORT_TOKEN_SHA256`（不可沿用 zkTLS 權杖） | 無 | 專用權杖 | `zkpdf`（只有完整版） | 不可 |

- 存取權杖只存 SHA-256；除了 `zkpassport` 與 `zkpdf`，各功能自己的 `*_TOKEN_SHA256` 未設定時都沿用 `DIW_ZKTLS_TOKEN_SHA256`，錢包只要填一個權杖。
- 「只放 secret 的值」寫在權限 0600 的 `server.conf`，或 Cloud Run 的 Secret Manager、Cloudflare 的 secret；不要提交、不要貼到對話或 issue。`diw-server config` 與 `/info` 都只顯示 `<set>`。
- 需要原生程式庫的功能，程式庫缺少對應後端時服務照常啟動，但 `/healthz` 回 503，`diw-server native-check` 會說明原因。

## 2. 常見組合

`deploy/examples/` 有可以直接改的範例，秘密欄位留空並註明怎麼產生：

| 範例 | 功能 | 用途 |
|---|---|---|
| [small-host.conf](../deploy/examples/small-host.conf) | `relay,zktls,oprf,play-integrity,oid4vp` | 1 GB VPS：錢包需要的公開服務全部放一台；原生程式庫用相容版也可以 |
| [own-prover.conf](../deploy/examples/own-prover.conf) | `zkpassport,zkpdf` | 另一台記憶體較大的主機，只替自己的錢包產生 zkPassport 與 zkPDF 證明 |

## 3. 各功能

- **中繼**（`/zktls/relay/{room}`）：讓不在同一網路的兩個裝置連線。只轉送端對端加密的資料，不儲存任何內容。
- **zkTLS 查驗主機**（`/zktls/*`，`features` 加 `zktls`）：以 TLSNotary 的 proxy 模式查驗持有人對政府查驗頁的網頁證明，並簽發網頁證明回執。只查驗已安裝簽章版型包中的頁面；建立查驗需要存取權杖，主機只存權杖的 SHA-256。簽章金鑰的根憑證指紋列在 `/info`，錢包加入服務端時讓使用者比對後加入信任。
- **Bonds 年齡查驗主機**（`/api/zkp/*`，可選，`features` 加 `bonds-age`）：與 Bonds 查驗網站相同的 API。預設只轉送證明包，由查驗方的手機驗證；設 `bonds_age_verify=true` 時改在主機驗證（需較大記憶體，不適合 1 GB 主機）；主機驗證會下載 zkID 6.0.0（本錢包預設）與 Bonds 相容 zkID 5.0.0 兩版的驗證金鑰（各約 0.4 GB 磁碟空間），兩版證明都能驗，收到 Bonds 相容版時在查驗狀態加註提示。
- **網頁查驗端**（`/verify`，可選，`features` 加 `verifier`）：查驗方選擇錢包支援的任一種證件（歐盟 PID、行動駕照、Photo ID、護照與文件衍生憑證、Bonds 的 MyData 問答（戶籍、所得、勞保）、W3C VC、數位憑證皮夾卡片、自然人憑證自發卡或自訂 DCQL），持卡人可掃描 QR Code、在同一台裝置直接開啟本錢包或證件的官方 App，或透過瀏覽器的數位憑證 API 出示，頁面顯示判定與揭露的欄位。可設 `verifier_access_token` 限制只有知道存取碼的人能建立查驗；`verifier_anchors_file` 可加入額外信任的發證者根憑證（PEM，如測試用 PID 發證者）。數位憑證 API 需要 HTTPS 的 `public_url`，回應綁定其 origin。設 `verifier_zk=true` 時，伺服器以原生程式庫（需含 UltraHonk 的完整版；只有相容版時可請聯盟成員驗算，見 5.2）驗證文件衍生憑證的 zkPDF 證明，頁面多出 zkPassport 零知識護照證明與行動駕照的 Longfellow 零知識範本，本機或聯盟能查驗年齡證明時再多一個年齡證明選項，結果中有證明時查驗方可選擇在瀏覽器以 WebAssembly 再驗一次（第一次啟動會下載數 KB 的 zkPDF 驗證金鑰）；不設時網頁查驗端不載入原生程式庫。
- **行動自然人憑證簽署**（`/twfido/sign`，可選，`features` 加 `twfido`）：以這台服務端的 SP 帳號向內政部要求行動自然人憑證簽署，SP 金鑰只放在服務端，不必放進 App。需要內政部核發的 SP 帳號；建立簽署需要存取權杖，避免被用來對任意身分證號推播。服務端看得到身分證號與要簽的位元組（不含文件），只放在記憶體、不寫入 log；簽章由錢包自行驗證。
- **信任聯盟**（`/.well-known/openid-federation`，可選，`features` 加 `federation`）：以 OpenID Federation 1.0 發佈這台服務端的 Entity Configuration，在 `diw_wallet_server` 中繼資料中列出簽章根憑證指紋、網頁查驗端 DID、功能與設定摘要。錢包信任該聯盟的 Trust Anchor 時，加入服務端就不必再逐字比對指紋。設定 `federation_subordinates_file` 時，這台服務端也能當上級（Intermediate 或 Trust Anchor），提供 `/federation/fetch` 與 `/federation/list`。
- **本專案 OPRF**（`/oprf/v1/*`，可選，`features` 加 `oprf`）：錢包以 zkPassport 電路產生「加鹽唯一識別碼」時使用的單一金鑰 OPRF（錢包 `docs/design/zkpassport.md` 5.5）。服務端只看到盲化後的點，看不到護照資料或私密 nullifier；金鑰只放在 secret，公鑰列在 `/oprf/v1/key` 與 `/info`。回答需要存取權杖，每個位址每小時有次數上限。需要含 `oprf` 的原生程式庫（錢包原生建置的 `zkpdf` 會一併開啟），否則 `/healthz` 回 503。
- **Play Integrity**（`/integrity/v1/*`，可選，`features` 加 `play-integrity`）：錢包回應要求「平台完整性」人臉比對的 zkPassport 請求時，以 zkPassport 的官方 Android 電路證明 App 與裝置的 Play Integrity 結果（錢包 `docs/design/zkpassport.md` 5.5）。錢包以存取權杖從 `/integrity/v1/config` 取得 Cloud 專案編號、向 Google 要求綁定聲明的權杖，再交給 `/integrity/v1/decode` 解開（A256KW、A256GCM）並驗證 Google 的 ES256 簽章、套件名稱與時間。專案編號與兩把金鑰只放在 secret；`/info` 只列出套件名稱與驗證金鑰的雜湊（`playIntegrity.keyHash`），本錢包的查驗端以它核對。需要含 `oprf` 的原生程式庫算雜湊（相容版也有），否則 `/healthz` 回 503。
- **自己的 zkPassport 證明器**（`/zkpassport/v1/jobs`，可選，`features` 加 `zkpassport`）：手機較慢或記憶體不足時，錢包把護照晶片的 SOD 與 DG1（不含照片 DG2）送到使用者自己的服務端產生 zkPassport 回應證明，再由手機送出。只接受持有專用權杖的請求（`zkpassport_token_sha256`，不沿用也不可等於可能分享出去的 zkTLS 權杖）；晶片資料與結果只放在記憶體，結果讀取一次即刪除，未讀取的 10 分鐘後刪除。一次證明一個，需要含 `zkpdf` 的原生程式庫（UltraHonk），否則 `/healthz` 回 503；記憶體高峰視護照簽章演算法而定，1 GB 主機可能不夠。建議與分享給他人的正式服務端分開，另跑一個只開 `zkpassport` 的實例。
- **自己的 zkPDF 證明器**（`/v1/zkpdf/jobs`，可選，`features` 加 `zkpdf`）：手機較慢或記憶體不足時，錢包把要證明的 PDF 頁面內容送到使用者自己的服務端產生 zkPDF 證明，再由手機驗證後使用。服務端看得到那幾頁的內容（含沒有要揭露的欄位），看不到整份 PDF；請求與結果只放在記憶體，結果最多留 10 分鐘。權杖未另設時沿用 `DIW_ZKPASSPORT_TOKEN_SHA256`。一次證明一個，與 zkPassport 共用；啟動時下載約 200 MB 的電路檔，證明時整個程序約需 2.5 GB（手機版電路）到 4 GB（桌面版）記憶體。錢包在「設定、零知識證明、進階」的自架主機填這台的網址與權杖，兩種證明都由它處理。與錢包 repo 的 `tools/zk-prover-server` 端點相同，擇一使用即可。
- **臨時證明器**（`diw-server prover`）：不需設定檔與權杖，在家用電腦執行後印出一次性的 QR Code，錢包掃描即可在同一個內網使用上面的證明器。只回應內網位址，以每次啟動新產生、由配對碼釘選的憑證走 TLS（手機正式版不允許內網明文 HTTP），配對碼用過一次即失效，之後的請求另以配對時導出的金鑰封裝並防止重送；關閉程式即結束。
- **OpenID4VP 轉送信箱**（`/oid4vp/v1/*`，可選，`features` 加 `oid4vp`）：手機當查驗方做線上查驗時，代收持卡人錢包取得請求與送出回應的網址。回應是以查驗方手機的金鑰加密的 JWE，服務端只轉存密文；回應被取走一次即刪除，未取走的 10 分鐘後刪除，全部只在記憶體。開工作階段需要存取權杖（`DIW_OID4VP_TOKEN_SHA256`，未設定時沿用 `DIW_ZKTLS_TOKEN_SHA256`）。
- **健康檢查**（`/healthz`）與**版本資訊**（`/info`，含設定摘要 `settingsSha256`）。

## 4. 金鑰與權杖

- 簽章金鑰（`zktls`）：簽查驗請求與網頁證明回執。自架主機第一次啟動時自動產生在 `data_dir/signing.pem`（權限 0600），之後沿用；也可以 `diw-server keygen <檔案> <對外網址>` 預先產生，再以 `DIW_SIGNING_KEY_FILE` 指定，或把整份 PEM 放進 `DIW_SIGNING_KEY_PEM`（Cloud Run 與 Cloudflare 用這個）。
- 換鑰會讓根憑證指紋改變，所有錢包都要重新確認信任，請備份 `signing.pem`。
- 存取權杖：設定只存 SHA-256（`DIW_ZKTLS_TOKEN_SHA256`，可用逗號列多個，方便輪換）。權杖本身交給要使用這台主機的人，填進錢包，或由錢包「分享設定」時勾選一併分享。
- 行動自然人憑證 SP（`twfido`）：`DIW_TWFIDO_SERVICE_ID` 與 `DIW_TWFIDO_AES_KEY`（內政部核發，AES 金鑰為 base64 的 32 位元組）、`DIW_TWFIDO_TOKEN_SHA256`（未設定時沿用 `DIW_ZKTLS_TOKEN_SHA256`；錢包只填一個權杖，兩者都要含錢包用的那個），測試帳號另設 `DIW_TWFIDO_ENVIRONMENT=uat`。AES 金鑰和其他秘密一樣只放在權限 0600 的 `server.conf`（或平台的 secret）。
- OPRF 金鑰（`oprf`）：`diw-server oprf-keygen` 印出新金鑰（`DIW_OPRF_KEY=0x…`，有原生 OPRF 時一併印出公鑰），和其他秘密一樣只放在權限 0600 的 `server.conf`（或平台的 secret）。`DIW_OPRF_TOKEN_SHA256` 未設定時沿用 `DIW_ZKTLS_TOKEN_SHA256`。換鑰時改 `DIW_OPRF_KEY_ID`；換鑰後所有加鹽識別碼都會改變，舊的不再對得上。
- Play Integrity（`play-integrity`）：在 Play Console「Play Integrity API」的傳統要求選擇自行管理回應加密金鑰，下載後把解密金鑰與驗證金鑰（都是 base64）及連結的 Cloud 專案編號設為 `DIW_PLAY_INTEGRITY_DECRYPTION_KEY`、`DIW_PLAY_INTEGRITY_VERIFICATION_KEY`、`DIW_PLAY_INTEGRITY_CLOUD_PROJECT`（步驟見錢包 `docs/google-play.md` 3.2）。三個值都只放 secret，不要提交；套件名稱不是 `diw.wallet.app` 時設 `DIW_PLAY_INTEGRITY_PACKAGE`。`DIW_PLAY_INTEGRITY_TOKEN_SHA256` 未設定時沿用 `DIW_ZKTLS_TOKEN_SHA256`；要讓其他人的錢包免權杖使用，見第 6 節的 `DIW_PLAY_INTEGRITY_PUBLIC`。
- 網頁查驗端（`verifier`）：DID 金鑰在 `verifier_key_dir/verifier-key.pem`；標準查驗用的 X.509 金鑰與憑證預設就是 zkTLS 的簽章金鑰（啟用 `zktls` 時），錢包加入信任後標準查驗也顯示 T2；沒有 zkTLS 時在 `verifier_key_dir/x509.pem`（SAN 為 `public_url` 的主機名，`signing_generate=false` 時每次啟動另產生），這時 `/info` 的 `signing` 列出它的根憑證供錢包比對。也可以 `diw-server keygen <檔案> <對外網址>` 產生後把 PEM 放進 `DIW_VERIFIER_X509_PEM`（優先於上述兩者；與 zkTLS 的根不同時，錢包要另外信任它）。換鑰會改變 `x509_hash` 的 client_id 與頁尾的根憑證指紋。
- 金鑰、權杖與憑證從不寫入 log。

## 5. 信任聯盟（OpenID Federation）

1. 產生聯盟金鑰：自架主機在 `features` 加 `federation` 後會自動產生 `data_dir/federation.pem`；不保存磁碟的平台用 `keygen <檔案> <對外網址> federation` 產生，放進 `DIW_FEDERATION_KEY_PEM`。
2. 設定 `DIW_FEDERATION_AUTHORITY_HINTS` 為上級（Trust Anchor 或 Intermediate）的 Entity Identifier；上級核發的 Trust Mark 放進 `DIW_FEDERATION_TRUST_MARKS`。
3. 把 `diw-server federation-jwks` 印出的公鑰交給上級登錄。
4. 自己當上級：準備 `federation_subordinates_file`（JSON：`{"subordinates":[{"entity_id":..., "jwks":{...}, "entity_types":[...]}]}`），每個下級可用 `diw-server federation-enroll <entity_id>` 讀取並檢查其 Entity Configuration，印出要加入的項目；加入前請和下級的業者比對金鑰指紋。檔案修改後不必重啟。項目可加 `constraints` 限制下級（例如 `{"max_path_length":0,"allowed_entity_types":["diw_wallet_server","openid_credential_verifier"]}`）；`allowed_entity_types` 要含 `openid_credential_verifier`，否則錢包不會經聯盟信任下級的網頁查驗端。
5. 錢包加入這台服務端時，確認視窗會一併列出聯盟的 Trust Anchor 與金鑰指紋，使用者勾選即可同時信任聯盟；也可以先在「信任錨點」頁的「OpenID Federation 信任錨點」加入 Trust Anchor。已信任 Trust Anchor 時，錢包會解析信任鏈，確認聯盟登錄的根憑證指紋與網頁查驗端 DID 和服務端回報的相同，就不必逐字比對；不同時拒絕信任。加入的服務端本身就是 Trust Anchor 時也一樣，以加入錨點時確認過的金鑰驗證。
6. 同時啟用 `verifier` 時，網頁查驗端 `/verify` 的金鑰也經聯盟公布（實體類型 `openid_credential_verifier`），不需要另外設定：信任該 Trust Anchor 的錢包收到這台的請求時（X.509、DID、數位憑證皮夾格式與瀏覽器 Digital Credentials API 都適用），沿聯盟確認簽署請求的金鑰，並顯示聯盟中的名稱（`DIW_VERIFIER_NAME`）。頁面的「查驗端識別」另有 `openid_federation`，直接以聯盟身分出示，只有支援 OpenID Federation 且信任該錨點的錢包能接受，所以不是預設。`DIW_FEDERATION_ENTITY_ID` 要和 `DIW_PUBLIC_URL` 相同（預設就是），錢包才找得到。

更換聯盟金鑰（不必讓錢包重新加入）：

1. `diw-server keygen <新檔案> <對外網址> federation` 產生新金鑰，`DIW_FEDERATION_ADDITIONAL_KEY_FILE` 指向新檔案（不保存磁碟的平台把內容放進 `DIW_FEDERATION_ADDITIONAL_KEY_PEM`），重新啟動。這時仍以舊金鑰簽署，但兩把都公布。
2. 這台有上級時，請上級重新執行 `federation-enroll`，以印出的兩把金鑰取代下級檔案中的 `jwks`。
3. 等錢包取得新金鑰。這台是 Trust Anchor 時，錢包開啟時每天檢查一次（沿聯盟確認時也會讀到），新金鑰由已確認的舊金鑰簽署，錢包會跳出彈窗請使用者確認後採用；這段期間沒有開啟或沒有確認的錢包，之後要重新比對指紋加入錨點，所以建議保留數週。這台只是下級時，等上級聲明的效期（預設 24 小時）過去即可。
4. 對調：新金鑰改放 `DIW_FEDERATION_KEY_FILE`（或 `_PEM`），舊金鑰改放 `DIW_FEDERATION_ADDITIONAL_KEY_FILE`（或 `_PEM`，只放公鑰即可），重新啟動。再等一段效期後移除舊金鑰，並請上級更新登錄；錢包發現舊金鑰不再公布時，也會請使用者確認是否移除。設了歷史金鑰檔時，用 `federation-retire` 把舊金鑰加進去（5.3）。

金鑰外洩時不要用這個流程：直接換成新金鑰，請上級更新登錄；若是 Trust Anchor 的金鑰，請使用者移除錨點後以新指紋重新加入。用 `federation-retire <金鑰檔> compromised` 登錄到歷史金鑰檔（5.3）後，還認得這台其他金鑰的錢包會在移除舊金鑰的彈窗標示外洩。

聯盟只決定錢包信不信任某台服務端，與 Play Integrity、OPRF 等功能誰能使用無關（見第 6 節）。

### 5.1 範例：一台常駐的輕量主機，之後再加全功能主機

情境：常駐的只有一台輕量 VPS（`https://lite.example.org`），之後才會在 Cloud Run 架全功能服務（`https://diw.example.org`），希望自己架的服務端都屬於以 `https://diw.example.org` 為 Trust Anchor 的聯盟。

錢包會釘選 Trust Anchor 的 Entity Identifier 與公鑰，所以這兩樣從一開始就要固定：先在 VPS 上跑一個只做聯盟的執行個體，用 `diw.example.org` 這個名字與一把之後會搬走的金鑰。

1. DNS：`diw.example.org` 先指向這台 VPS（經 Cloudflare 代理時，SSL 模式用「完整（嚴格）」）。
2. 在 VPS 新增第二份設定 `/etc/diw-server/anchor.conf`（權限 0600），只開 `federation`：

   ```
   DIW_PUBLIC_URL=https://diw.example.org
   DIW_FEATURES=federation
   DIW_LISTEN_PORT=8081
   DIW_DATA_DIR=/var/lib/diw-anchor
   DIW_FEDERATION_ORGANIZATION_NAME=<組織名稱>
   DIW_FEDERATION_SUBORDINATES_FILE=/etc/diw-server/subordinates.json
   ```

   `subordinates.json` 先寫 `{"subordinates":[]}`。
3. 第二個 systemd 服務：把 `deploy/systemd/diw-server.service` 複製成 `/etc/systemd/system/diw-anchor.service`，改三處：`StateDirectory=diw-anchor`、加一行 `Environment=DIW_CONFIG=/etc/diw-server/anchor.conf`、`ExecStartPre` 結尾的設定檔改成 `/etc/diw-server/anchor.conf`。記憶體上限可降到 `MemoryMax=300M`。`systemctl enable --now diw-anchor` 後，第一次啟動會產生 `/var/lib/diw-anchor/federation.pem`。
4. Caddy 依主機名稱轉給兩個執行個體，`/etc/caddy/Caddyfile` 改成兩個站台：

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

   用 compose 時，同理再加一個服務（另一份 env_file 與資料卷），Caddyfile 指向各自的容器。
5. 輕量主機（原本的 `server.conf`）：`DIW_FEATURES` 加 `federation`，設 `DIW_FEDERATION_AUTHORITY_HINTS=https://diw.example.org`，重新啟動。
6. 登錄下級：在 VPS 上執行 `DIW_CONFIG=/etc/diw-server/anchor.conf /opt/diw-server/bin/diw-server federation-enroll https://lite.example.org`，確認印出的指紋與 `diw-server federation-jwks`（輕量主機的設定）的金鑰相同，把輸出的項目加進 `subordinates.json` 的陣列。不必重新啟動。
7. 錢包：在「OpenID Federation 信任錨點」加入 `https://diw.example.org`，與 `diw-server federation-enroll https://diw.example.org` 印出的指紋比對後加入。之後加入輕量主機時，錢包會沿聯盟確認，不必逐字比對根憑證指紋。
8. 備份 `/var/lib/diw-anchor/federation.pem` 與 `subordinates.json`。金鑰遺失時，每個錢包都要重新加入 Trust Anchor；要更換金鑰時照第 5 節的步驟，錢包會請使用者確認後採用新金鑰。

另一種做法是 VPS 一直當 `diw.example.org`：把輕量主機的設定直接改成這個網址並加上 `DIW_FEDERATION_SUBORDINATES_FILE`，同一個執行個體就是 Trust Anchor，不必另開 `diw-anchor`；全功能服務改當下級，替 VPS 做跑不動的運算（見 5.2）。

要把 Trust Anchor 搬到 Cloud Run 時：

1. 把 `federation.pem` 的內容放進全功能服務設定的 `DIW_FEDERATION_KEY_PEM`（secret），`subordinates.json` 以另一個 secret 掛載並以 `DIW_FEDERATION_SUBORDINATES_FILE` 指向它；`DIW_PUBLIC_URL` 維持 `https://diw.example.org`。
2. Cloud Run 綁定自訂網域 `diw.example.org`，確認 `https://diw.example.org/.well-known/openid-federation` 由新服務回應後，再把 DNS 改過去。
3. 停掉 VPS 上的 `diw-anchor`，從 Caddyfile 移除該站台。Entity Identifier 與金鑰都沒變，錢包與下級不必重新設定。
4. 之後每次修改下級清單都要更新該 secret 並部署新版本。

### 5.2 聯盟內轉送功能

聯盟成員可以把自己沒有的功能轉給其他成員（設計見 [DESIGN.md](DESIGN.md) 4.2）。可轉送的有 `play-integrity`、`oprf`、`zkpassport`（證明工作）、`bonds-age`（年齡查驗）與 `zk-verify`（替網頁查驗端驗算零知識證明）；zkTLS、網頁查驗端、中繼、轉送信箱與行動自然人憑證綁定這台服務端的金鑰或帳號，不轉送。

範例：常駐的 VPS 就是 `https://diw.example.org`（Trust Anchor，錢包設定的服務端），Cloud Run（`https://run.example.org`）當下級，替 VPS 做它跑不動的證明與驗證：

- VPS：`DIW_FEATURES` 含 `federation` 與它自己跑得動的功能（`relay,zktls,oprf,play-integrity,oid4vp,federation` 等），`DIW_FEDERATION_SUBORDINATES_FILE` 登錄 Cloud Run，`DIW_FEDERATION_FORWARD=zkpassport,bonds-age`。錢包用的權杖照舊設在 VPS（`DIW_ZKPASSPORT_TOKEN_SHA256` 等），VPS 核對後才轉送。
- Cloud Run：`DIW_FEATURES` 含 `federation,zkpassport,bonds-age`（要在服務端驗證年齡證明時再加 `DIW_BONDS_AGE_VERIFY=true`），`DIW_FEDERATION_AUTHORITY_HINTS=https://diw.example.org`，`DIW_FEDERATION_SHARE=zkpassport,bonds-age`。它的 `DIW_ZKPASSPORT_TOKEN_SHA256` 可以設一個只有自己知道的權杖：VPS 轉來的請求以聯盟簽章授權，不用權杖。
- Cloud Run 縮到 0 時，第一次請求要等它啟動；`maxScale` 維持 1，工作與工作階段才會留在同一個執行個體。
- VPS 的 `/info` 會列出 `zkpassport`、`bonds-age`，錢包不必改設定。Bonds 年齡查驗的 `responseUrl` 是 Cloud Run 的網址，持有人的手機直接送到那裡。

讓 VPS 的網頁查驗端也能查驗零知識證明（`zk-verify`，設計見 [DESIGN.md](DESIGN.md) 3.6）：

- VPS：`DIW_FEATURES` 含 `verifier,federation`，設 `DIW_VERIFIER_ZK=true`，`DIW_FEDERATION_FORWARD` 加上 `zk-verify`。原生程式庫可以是相容版：它檢查證明以外的所有項目。
- Cloud Run：`DIW_FEDERATION_SHARE` 加上 `zk-verify`，需要完整版原生程式庫（`diw-server native-check` 顯示含 `noir_ultrahonk`）。不必開 `verifier`。
- 查驗方在頁面選擇轉交方式：每次詢問（預設）、直接轉交或停用。詢問時頁面列出會送出的內容與風險，同意後才送出。
- 要由成員查驗年齡證明時，Cloud Run 另需 `bonds-age` 與 `DIW_BONDS_AGE_VERIFY=true`，兩邊的轉送與分享清單都含 `bonds-age`，VPS 自己不開 `bonds-age`。

Play Integrity 與 OPRF 也可以這樣轉。另外還有：

- 依負載分配：同一個功能有兩個以上的下級分享時（例如兩台 zkPassport 證明器），新的請求交給最空的一台，滿載就換下一台，不必設定。各台的上限就是它自己的 `DIW_ZKPASSPORT_QUEUE`、`DIW_BONDS_AGE_MAX_SESSIONS`、`DIW_PLAY_INTEGRITY_TOTAL`、`DIW_OPRF_TOTAL`，效能較好的一台可以設大一點。全部滿載時錢包收到「忙碌」，同一個錢包超過每位址上限時不會換台。負載只有聯盟成員看得到，服務端的 log（`diw.server.federation`）記錄每次分給誰。還沒升級的成員不回報負載，排在有回報且有空的成員之後，仍可一起使用。
- 替代錨點：`DIW_FEDERATION_FORWARD_ANCHORS=https://diw.example.org,https://backup.example.org` 依序嘗試，前一個連不上就換下一個；每個錨點都要把這台服務端登錄為下級。
- 順序 `DIW_FEDERATION_FORWARD_ORDER`：`local`（預設）時本機有的功能直接在本機回應，本機沒有、失敗或滿載才交給聯盟；`federation` 時 Play Integrity 與 OPRF 先交給聯盟分配，錨點依負載把請求分給自己、提出請求的成員與分享該功能的下級。輪到提出請求的成員時，錨點只回一個簽章過的「自行處理」指派，成員直接在本機回應，結果不經過錨點。錨點自己也可以設 `federation`，把請求分給下級分擔。
- 暫時自行回應：成員自己也設定了同一個功能（同一組金鑰）時，所有成員都沒回應就由它自己回應，回應帶 `DIW-Federation-Fallback: local`；沒有設定時回 503。OPRF 要放同一把 `DIW_OPRF_KEY`，否則加鹽識別碼會和其他成員不同。zkPassport 與 Bonds 年齡查驗在本機有啟用時本來就先在本機處理，本機滿載才把新工作交給聯盟。
- 回應簽章：成員之間的每個回應都以聯盟金鑰簽署（標頭 `DIW-Federation-Response`）；錨點轉交下級的結果時，附上下級的原始簽章與錨點對該下級的 Subordinate Statement，錢包設定的服務端驗過後再以自己的金鑰簽給錢包。簽章不對的回應會被略過，換下一個成員。
- 聯盟總能力：錢包設定的服務端 `/info` 的 `federation.capabilities` 列出本機功能、錢包經這台可用的功能、每個成員提供的功能與合計；`GET /federation/v1/capabilities` 是成員之間查詢用的公開端點。

服務端之間的請求以各自的聯盟金鑰簽署，只接受下級檔案裡的成員與自己的上級。轉送經過的成員看得到請求與結果（zkPassport 證明工作包含 SOD 與 DG1；`zk-verify` 只有證明、公開輸入與驗證金鑰），看不到錢包的位址；只和自己信任的服務端組成聯盟。

不想讓 Trust Anchor 跟著某台服務端，也可以用一個專給聯盟的網域（例如 `federation.example.org`）長期放在常駐主機上，全功能服務端與輕量主機都當它的下級。

### 5.3 選用功能

以下是 OpenID Federation 1.0 的選用部分，預設都關閉，一般聯盟不需要。每個端點啟用後才會出現在 `federation_entity` 中繼資料。三個 JSON 檔修改後不必重啟；改壞時沿用上一份正確內容並在 log 警告，啟動時就有錯則不會啟動。

**核發 Trust Mark**（規格第 7 節、8.4 到 8.6）：`DIW_FEDERATION_TRUST_MARKS_FILE` 指向：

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

- `types` 是這台核發的種類，每種可加 `logo_uri`、`ref`、`lifetime_hours`（預設 720）與 `delegation`；`issued` 是發給誰，可加 `"revoked": true` 撤銷，或 `expires_at` 提早到期。撤銷或刪除項目後，已發出的標記在狀態端點立即變成 `revoked`。發給自己的標記會自動放進自己的 Entity Configuration。
- 端點：`/federation/trust-mark`（取得標記）、`/federation/trust-mark-status`（查狀態）、`/federation/trust-marked`（列出持有者）；`/federation/list` 也能用 `trust_marked`、`trust_mark_type` 篩選。
- 這台是 Trust Anchor 時，自己核發的種類會自動列入 `trust_mark_issuers`。要授權其他核發者時，在檔案加 `"trust_mark_issuers": {"<種類>": ["<entity id>"]}`（空陣列代表任何人）；種類屬於其他單位時加 `"trust_mark_owners": {"<種類>": {"sub": "<擁有者>", "jwks": {...}}}`，核發者要有擁有者的委派：擁有者執行 `diw-server federation-delegate <種類> <核發者 entity id> [天數]`，核發者把輸出放進該種類的 `delegation`。
- 持有者可以把標記寫在 `DIW_FEDERATION_TRUST_MARKS`，或設 `DIW_FEDERATION_TRUST_MARK_SOURCES=https://diw.example.org https://diw.example.org/marks/member`（核發者與種類以空白分開，多組以逗號分開），由服務端自動取得並在到期前更新。

**Resolve 端點**（8.3）：`DIW_FEDERATION_RESOLVE=true` 讓別人請這台解析某個實體，回應含信任鏈、套用政策後的中繼資料與驗證過的 Trust Mark。錢包在中間實體或查驗端暫時連不上時會問錨點的這個端點，取回的信任鏈仍由錢包自己驗證。這個端點會應陌生人的要求連線到外部網址，所以只連公開的 HTTPS 位址，並以 `DIW_FEDERATION_RESOLVE_PER_ADDRESS`（每位址每小時 60）與 `DIW_FEDERATION_RESOLVE_TOTAL`（合計 1000）限制。

**信任鏈標頭**（4.3）：`DIW_FEDERATION_TRUST_CHAIN=true` 時，網頁查驗端以 `openid_federation` 出示的請求附上這台的信任鏈，錢包不必再連線到聯盟。

這台有上級時，以上兩項都需要 `DIW_FEDERATION_ANCHORS_FILE`：`{"anchors": [<diw-server federation-enroll <Trust Anchor> 印出的項目>]}`，加入前請比對指紋。沒有上級時自己就是錨點，不必設定。

**歷史金鑰**（8.7）：`DIW_FEDERATION_HISTORICAL_KEYS_FILE` 指向 `{"keys": [...]}`，每把停用的金鑰用 `diw-server federation-retire <金鑰檔> [unspecified|compromised|superseded]` 印出項目（只含公鑰；不寫原因代表正常到期）。端點是 `/federation/historical-keys`。標示 `compromised` 的金鑰簽過的 Trust Mark 一律視為無效。

**端點用戶端驗證**（8.8）：`DIW_FEDERATION_CLIENT_AUTH` 列出可以驗證身分的端點，`DIW_FEDERATION_CLIENT_AUTH_REQUIRED` 列出必須驗證的端點，名稱為 `fetch`、`list`、`resolve`、`trust_mark`、`trust_mark_status`、`trust_mark_list`、`historical_keys`。方法是 `private_key_jwt`，以下級的聯盟金鑰，或能沿信任鏈到 `DIW_FEDERATION_ANCHORS_FILE` 錨點的實體的聯盟金鑰簽署。錢包不驗證身分，所以不要把 `fetch` 設為必須，否則沒有錢包能確認經過這台的信任鏈；`trust_mark_status` 設為必須時，錢包查不到標記狀態。

**`trust_anchor_hints`**（3.1.2）：`DIW_FEDERATION_TRUST_ANCHOR_HINTS` 列出這台信任的 Trust Anchor，只有有上級的實體能設。

`federation-enroll` 會標出下級是否為中間實體（`intermediate`）；下級檔案的每個項目都有這個欄位時，`/federation/list` 才支援 `intermediate` 篩選。規格第 12 節的 OpenID Connect 用戶端登錄不適用：這台服務端與錢包都不是 OpenID Provider 或 Relying Party。

## 6. 讓其他人的錢包使用 Play Integrity

官方 zkPassport Android 電路的權杖是 Google 以 App 擁有者在 Play Console 的金鑰加密與簽署的，只有持有該 App 解密金鑰的服務端能解開。所以：

- 使用本專案 App（`diw.wallet.app`）的人，只能用 App 擁有者的服務端解開；其他人自架的服務端無法替這個 App 解碼。
- Fork 改用自己的套件名稱時，要在自己的 Play Console 啟用 Play Integrity，設定自己的三個 secret（第 4 節），解開的就是自己 App 的權杖。

App 擁有者要讓別人的錢包也能使用時，在設定 `play-integrity` 的服務端加上：

```
DIW_PLAY_INTEGRITY_PUBLIC=true
```

- `/integrity/v1/config` 與 `/integrity/v1/decode` 不再需要存取權杖；仍只解開 `DIW_PLAY_INTEGRITY_PACKAGE` 的權杖，並受 `DIW_PLAY_INTEGRITY_PER_ADDRESS` 與 `DIW_PLAY_INTEGRITY_TOTAL` 限制。
- 開啟後任何人都能讀到 Cloud 專案編號（錢包向 Google 要權杖需要它），兩把金鑰仍只在 secret。專案編號被他人拿去要權杖會用掉你的每日配額，所以預設關閉，需要時再開。
- `/info` 的 `playIntegrity` 會多一個 `"public": true`。
- 這與信任聯盟的互信無關（聯盟成員之間的轉送見 5.2）：錢包在「零知識證明」設定的「Play Integrity 服務」另外填這台服務端的網址即可，不必信任它、也不必是錢包的正式服務端。查驗端以這台服務端 `/info` 的 `playIntegrity.keyHash` 核對。

### 6.1 不加入聯盟，直接轉給公開的服務端

其他人自架的服務端可以替自己的錢包使用者代為設定：在對方的服務端加上

```
DIW_PLAY_INTEGRITY_UPSTREAM=https://<開啟公開模式的服務端>
```

- 不需要 Play Integrity 的金鑰，也不要在 `DIW_FEATURES` 加 `play-integrity`（兩者擇一）；不必加入對方的信任聯盟，對方也不必登錄你。
- 錢包使用者只要設定自己的服務端，不必另填「Play Integrity 服務」。存取方式照這台自己的設定：`DIW_PLAY_INTEGRITY_TOKEN_SHA256`（未設定時沿用 `DIW_ZKTLS_TOKEN_SHA256`），或 `DIW_PLAY_INTEGRITY_PUBLIC=true`；次數先受這台的 `DIW_PLAY_INTEGRITY_PER_ADDRESS` 與 `DIW_PLAY_INTEGRITY_TOTAL` 限制。
- `/info` 的 `playIntegrity` 公布上游的 `appId` 與 `keyHash`，查驗端核對的是同一把金鑰，電路照常可用。
- 上游只看得到這台服務端的位址，這台所有錢包共用上游的每位址上限；使用的人多時，請上游調高 `DIW_PLAY_INTEGRITY_PER_ADDRESS`，或改用信任聯盟（5.2，上游以每個錢包分別計次）。上游沒開公開模式或連不上時，錢包會收到 502 `upstream_unavailable`。

## 7. 錢包端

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
