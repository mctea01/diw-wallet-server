# 部署

性質：現行。怎麼把服務端跑起來；各功能要設哪些值、哪些是 secret 見 [configuration.md](configuration.md)，設計與理由見 [DESIGN.md](DESIGN.md) 第 5 節，部署驗收的進度見 [STATUS.md](STATUS.md)。

## 0. 選哪一種

| 方式 | 適合 | 原生證明程式庫 | 磁碟 | 費用 |
|---|---|---|---|---|
| 容器（compose 加 Caddy） | 有一台 VPS，想一行指令更新 | 映像內建完整版（需 CPU 支援 x86-64-v2） | 保存 | 主機費用 |
| systemd（不用容器） | 小型或較舊的 VPS、不想裝 Docker | 發行檔內附完整版與相容版，自動選擇 | 保存 | 主機費用 |
| Google Cloud Run | 沒有主機、用量少 | 映像內建完整版 | 不保存，金鑰放設定 | 用量計費，個人用量通常免費 |
| Cloudflare Containers | 已在用 Cloudflare | 映像內建完整版 | 不保存，金鑰放設定 | Workers Paid 每月 5 美元起 |
| 臨時證明器 `diw-server prover` | 只想用家用電腦替自己的手機產生 zkPassport、zkPDF 證明或擔任 zkTLS 查驗主機 | 內建 | 不需要 | 無 |

1 GB 的 VPS 用相容版也能跑中繼、zkTLS 查驗主機、OPRF、Play Integrity、網頁查驗端與 OpenID4VP 轉送信箱；只有 zkPassport 證明器與 zkPDF 需要完整版與較大的記憶體（第 7 節）。

## 1. 需求


- 一個網域，DNS 已指向主機（Cloud Run、Cloudflare 可用平台提供的網址）。
- 對外開放 80 與 443 連接埠（自架主機）。
- 1 GB 記憶體即可，建議另加 1 GB swap。

TLS 憑證由 Caddy 自動向 Let's Encrypt 申請與更新，不需要手動操作。

## 2. 一份設定檔，所有部署方式共用

所有部署方式都讀同一份 `server.conf`，格式是 `DIW_<鍵>=值`，同時是 systemd 的 EnvironmentFile、compose 的 `env_file`、Cloud Run 的 Secret 與 Cloudflare 的 secret。範本是 [deploy/server.conf.example](deploy/server.conf.example)，由程式的設定清單產生（`diw-server config-template`），測試會檢查範本、各部署檔與程式一致。

```sh
cp deploy/server.conf.example server.conf   # 至少改 DIW_PUBLIC_URL；也可從 deploy/examples/ 的範例開始
chmod 600 server.conf                       # 含金鑰或權杖時
```

- 部署方式之間只有「在哪裡監聽、資料放哪裡」的預設不同，由各映像或服務檔設定的 `DIW_PLATFORM` 決定（`host`、`container`、`compose`、`cloudrun`、`cloudflare`），不必改設定檔。例如 Cloud Run 與 Cloudflare 的磁碟不保存，預設 `signing_generate=false`，資料放在 `/tmp/diw-server`。
- 同名的環境變數會覆寫設定檔。設定檔中的未知鍵會讓服務拒絕啟動，打錯字不會被默默忽略。
- `diw-server config` 印出實際生效的設定（金鑰與權杖只顯示 `<set>`）與設定摘要；`/info` 的 `settingsSha256` 是同一個摘要，不含部署相關的鍵與秘密。把同一份設定部署到不同平台後，摘要相同就代表設定完全一致。

### 升級後的設定檔

服務端加入新功能時，舊的 `server.conf` 照樣可以啟動（新設定都有預設值），不必重新設定。`diw-server config-upgrade` 把舊檔改寫成新版範本的版面：

- 原本設定的值一字不改（含引號），移到該鍵目前的說明下面；小寫 `key=value` 與 `export` 開頭的行改成 `DIW_<鍵>=值`；改名的鍵自動換成新名稱。
- 舊檔沒有提到的設定（新功能）以註解列出並附說明與預設值，和範本一樣；要用時拿掉行首的 `#` 再填值。
- 自己寫的註解保留在它原本所在的那個鍵上方；範本自己的檔頭、分組標題與說明換成新版的。註解掉的值（例如暫時停用的金鑰）如果和範本不同也會保留。
- 這一版不讀的鍵（打錯字或已移除）改成註解，放到檔案最後的「Not read by this version」一節，不會被刪掉。
- 舊檔複製成同一目錄的 `server.conf.<時間>.bak`（權限相同），確認後可刪除；檔案原地改寫，擁有者與權限不變。改寫後再執行一次不會再有變化。

各部署方式：

- systemd：新版的服務檔在每次啟動前執行 `config-upgrade --auto`，升級後 `systemctl restart diw-server` 即可。舊的服務檔沒有這一行時，重新複製 `deploy/systemd/diw-server.service` 並 `systemctl daemon-reload`，或手動執行 `sudo /opt/diw-server/bin/diw-server config-upgrade /etc/diw-server/server.conf`；服務本身沒有寫入 `/etc` 的權限，只會在紀錄中提醒。
- compose：服務是以環境變數收到設定，看不到檔案。更新映像後在專案目錄執行一次：
  ```sh
  docker compose pull
  docker compose run --rm --no-deps --user "$(id -u)" -v "$PWD:/conf" server config-upgrade /conf/server.conf
  docker compose up -d
  ```
- Cloud Run、Cloudflare：設定在 secret 裡，以標準輸入輸出轉換本機那一份後重新上傳：
  ```sh
  docker run --rm -i ghcr.io/mctea01/diw-wallet-server:latest config-upgrade - < server.conf > server.new.conf
  ```
  確認 `server.new.conf` 後改名為 `server.conf`，再依第 5、6 節更新 secret（`gcloud secrets versions add` 或 `wrangler secret put`）。服務啟動時發現 secret 是舊版會在紀錄中提醒。
- 直接執行或檔案可寫入的容器掛載：服務啟動時自動改寫，紀錄會寫出新增了哪些設定與備份檔名。

只想檢查不改寫時用 `diw-server config-upgrade --check`（檔案需要更新時結束碼為 1）。不想讓啟動自動改寫時在設定檔加上 `DIW_CONFIG_UPGRADE=off`，啟動時只記錄提醒。設定檔中有這一版不讀的鍵時，啟動不會自動改寫，照舊拒絕啟動並說明哪一行，以免打錯字被默默註解掉；確認後用 `config-upgrade` 手動改寫。

更早的版本：舊的 `/etc/diw-server/server.conf`（小寫 `key=value`）照樣可讀。compose 不再從 `.env` 讀服務設定，請把設定移到 `server.conf`：`DIW_DOMAIN=diw.example.org` 改為 `DIW_PUBLIC_URL=https://diw.example.org`，其他鍵照抄（`DIW_` 前綴、大寫）；`.env` 只剩映像版本與記憶體上限。Cloud Run 與 Cloudflare 原本分開的環境變數與 secret，改為整份 `server.conf` 一個 secret。

## 3. 方式一：容器（建議）

```sh
git clone https://github.com/mctea01/diw-wallet-server && cd diw-wallet-server
cp deploy/server.conf.example server.conf   # 填入 DIW_PUBLIC_URL 與 DIW_ACME_EMAIL
docker compose up -d
```

- 映像由 CI 在穩定版（`v*` 標籤）發佈時推到 `ghcr.io/mctea01/diw-wallet-server`，標籤為版本號與 `latest`；目前發佈過的版本見 [Releases](https://github.com/mctea01/diw-wallet-server/releases)。
- 兩個容器都讀 `server.conf`：服務讀全部設定，Caddy 只用 `DIW_PUBLIC_URL` 與 `DIW_ACME_EMAIL`。服務的健康檢查通過後，Caddy 才會啟動。
- 查看狀態：`docker compose ps`。查看紀錄：`docker compose logs`。更新：`docker compose pull && docker compose up -d`。
- 啟用 zkTLS 查驗主機（各功能的設定見 [configuration.md](configuration.md)）：在 `server.conf` 設 `DIW_FEATURES=relay,zktls,bonds-age`，執行 `docker compose run --rm server hash-token` 輸入自訂的權杖（至少 16 字元），把印出的值填進 `DIW_ZKTLS_TOKEN_SHA256`，再 `docker compose up -d`。簽章金鑰會自動產生在 `server-data` volume，請備份其中的 `signing.pem`（`docker compose cp server:/var/lib/diw-server/signing.pem .`）。
- 原生映像（實驗）：在 `.env` 設 `DIW_VERSION=<版本>-native`，其他不變，見下方「原生執行檔」。

## 4. 方式二：不用容器（systemd）

1. 安裝 [Caddy](https://caddyserver.com/docs/install)。不需要另外安裝 Java：Release 的 `diw-server-<版本>.tar` 附精簡的 Java 執行環境（`runtime/`）。只有 x86_64 Linux 主機可用；glibc 2.28 以上的系統都能執行，原生證明程式庫的需求見下方「小型或較舊的主機」。
2. 解壓到 `/opt/diw-server`：
   ```sh
   mkdir -p /opt/diw-server
   tar xf diw-server-<版本>.tar -C /opt/diw-server --strip-components=1
   ```
   解壓後應有 `/opt/diw-server/bin/diw-server`、`runtime/` 與 `deploy/`。想改用自己的 Java 21 時，設定 `JAVA_HOME` 即可。
3. 複製設定與服務檔：
   ```sh
   mkdir -p /etc/diw-server
   cp deploy/server.conf.example /etc/diw-server/server.conf   # 修改 DIW_PUBLIC_URL
   cp deploy/systemd/diw-server.service /etc/systemd/system/
   systemctl daemon-reload && systemctl enable --now diw-server
   ```
4. 設定 Caddy：
   - 把 `deploy/caddy/Caddyfile` 複製到 `/etc/caddy/Caddyfile`。
   - 以 `systemctl edit caddy` 讓 Caddy 讀同一份設定：
     ```
     [Service]
     EnvironmentFile=/etc/diw-server/server.conf
     Environment=DIW_UPSTREAM=127.0.0.1:8080
     ```
   - 執行 `systemctl restart caddy`。

服務當掉時，systemd 會自動重啟它；紀錄寫進 journald（`journalctl -u diw-server`）。第一次啟動時會在資料目錄建立類別快取（`diw-server.jsa`），之後啟動時間約減半。

## 5. 方式三：Google Cloud Run（不需主機）

Cloud Run 自己處理 TLS，不用 Caddy；沒有連線時縮到 0 個執行個體，只在使用時計費，個人用量通常在免費額度內。

1. 映像：Cloud Run 不能直接拉 ghcr.io。建立一個 Artifact Registry 遠端存放區代理 ghcr.io：
   ```sh
   gcloud artifacts repositories create ghcr --repository-format=docker --location=asia-east1 \
     --mode=remote-repository --remote-docker-repo=https://ghcr.io
   ```
   映像位址為 `asia-east1-docker.pkg.dev/<專案>/ghcr/mctea01/diw-wallet-server:<版本>`。
2. 產生簽章金鑰（Cloud Run 的磁碟在冷啟動後消失，不能讓服務自己產生）：
   ```sh
   docker run --rm -v "$PWD:/out" --user "$(id -u)" --entrypoint /opt/diw-server/bin/diw-server \
     ghcr.io/mctea01/diw-wallet-server:<版本> keygen /out/signing.pem https://<對外網址>
   ```
   使用網頁查驗端時另以 `keygen /out/verifier.pem https://<對外網址> verifier` 產生查驗端金鑰，信任聯盟用 `federation`。
3. 存取權杖：自訂一個至少 16 字元的權杖，以 `printf '%s\n' "<權杖>" | docker run --rm -i --entrypoint /opt/diw-server/bin/diw-server ghcr.io/mctea01/diw-wallet-server:<版本> hash-token` 取得 SHA-256。
4. 編輯 `server.conf`：`DIW_PUBLIC_URL`、`DIW_FEATURES`、`DIW_ZKTLS_TOKEN_SHA256`，並把金鑰放成一行（換行寫成 `\n`）：
   ```sh
   printf 'DIW_SIGNING_KEY_PEM=%s\n' "$(tr -d '\r' < signing.pem | tr '\n' '|' | sed 's/|/\\n/g')" >> server.conf
   ```
   `tr -d '\r'` 不可省略：0.5.40（含）以前的 `keygen` 在金鑰內文留下 CR，會讓設定檔在該處斷行而拒絕啟動。
5. 整份設定存進 Secret Manager，讓服務帳號可以讀取：
   ```sh
   gcloud secrets create diw-server-conf --data-file=server.conf
   gcloud secrets add-iam-policy-binding diw-server-conf \
     --member=serviceAccount:<專案編號>-compute@developer.gserviceaccount.com --role=roles/secretmanager.secretAccessor
   ```
   之後改設定：`gcloud secrets versions add diw-server-conf --data-file=server.conf`，再重新部署。保存好 `signing.pem` 後可從本機刪除。
6. 編輯 `deploy/cloudrun/service.yaml`：把 `IMAGE` 換成上面的映像位址。部署並開放公開存取：
   ```sh
   gcloud run services replace deploy/cloudrun/service.yaml --region asia-east1
   gcloud run services add-iam-policy-binding diw-wallet-server --region asia-east1 \
     --member=allUsers --role=roles/run.invoker
   ```
7. 對外網址：可直接用部署後顯示的 `https://...run.app`，或以 `gcloud beta run domain-mappings create` 綁定自己的網域。改網址後要同步更新 `DIW_PUBLIC_URL`。

注意：

- 執行個體上限固定為 1。中繼的兩端必須連到同一個執行個體，不可調高。
- 每條 WebSocket 連線最長 60 分鐘，中繼房間的上限是 15 分鐘，不受影響。
- 閒置後第一次連線需要冷啟動（JVM 映像數秒，原生映像不到 1 秒）。要避免可把 `minScale` 改為 1，但會持續計費。

### 5.1 聯盟的重運算（zkPassport 與 zkPDF 證明）

常駐的小主機當信任聯盟的上級，Cloud Run 替它產生 zkPassport 證明，也直接替錢包產生 zkPDF 證明（設定的關係見 [configuration.md](configuration.md) 5.2）。改用 [deploy/cloudrun/compute.yaml](../deploy/cloudrun/compute.yaml)，不要用 `service.yaml`：證明在請求回應之後才在背景執行，預設的計費方式這時不給 CPU，而且 1 vCPU、1 GiB 不夠。

1. 存放區同第 5 節第 1 步。網址就是這台在聯盟中的身分，之後改名要重新登錄，所以先決定：自己的子網域（見下方「自己的網域」），或部署前就能算出的 `https://diw-compute-<專案編號>.<區域>.run.app`。
2. `keygen /out/federation.pem https://<網址> federation` 產生聯盟金鑰，記下印出的指紋。`server.conf`：
   ```
   DIW_PUBLIC_URL=https://<網址>
   DIW_FEATURES=federation,zkpassport,zkpdf
   DIW_ZKPASSPORT_TOKEN_SHA256=<權杖的 SHA-256>
   DIW_FEDERATION_AUTHORITY_HINTS=https://<小主機>
   DIW_FEDERATION_SHARE=zkpassport
   ```
   再以第 5 節第 4 步的寫法加上一行 `DIW_FEDERATION_KEY_PEM=`（來源換成 `federation.pem`）。
3. 建立專用服務帳號 `gcloud iam service-accounts create diw-compute-run`，依第 5 節第 5 步建立 secret，只授權這個服務帳號讀取。
4. 換掉 `compute.yaml` 的 `PROJECT` 與 `REGION`，以 `gcloud run services replace` 部署並開放 `allUsers` 呼叫。檢查 `/info` 的 `zkpassport.available` 為 `true`；不要從外部檢查 `/healthz`。
5. 小主機：`diw-server federation-enroll https://<網址>`，指紋與第 2 步相同後，把輸出加進 `federation_subordinates_file`；設 `DIW_FEDERATION_FORWARD=zkpassport` 與 `DIW_ZKPASSPORT_TOKEN_SHA256`（錢包使用的權杖，不可與 zkTLS 相同），`DIW_FEATURES` 不加 `zkpassport`，重新啟動。
6. 對小主機送空的工作，回 `invalid_request` 表示已轉到 Cloud Run：
   ```sh
   curl -X POST https://<小主機>/zkpassport/v1/jobs -H "Authorization: Bearer <權杖>" -H 'Content-Type: application/json' -d '{}'
   ```

zkPDF 不經小主機轉送：錢包「零知識證明」進階設定的自架主機直接填 `https://<網址>` 與同一個 zkPassport 權杖，zkPassport 與 zkPDF 都由 Cloud Run 處理。以 `curl -H "Authorization: Bearer <權杖>" https://<網址>/v1/health` 列出電路組合表示可用。

要讓這台同時提供全部功能時，在 `server.conf` 加上：

```
DIW_FEATURES=relay,zktls,bonds-age,verifier,oid4vp,federation,zkpassport,zkpdf
DIW_ZKTLS_TOKEN_SHA256=<與小主機相同的 SHA-256，錢包只要一個權杖>
DIW_VERIFIER_ZK=true
DIW_FEDERATION_FORWARD=play-integrity,oprf
DIW_FEDERATION_SHARE=zkpassport,bonds-age,zk-verify
```

- 再各以 `keygen` 產生簽章金鑰與查驗端金鑰，照第 5 節第 4 步的寫法放進 `DIW_SIGNING_KEY_PEM` 與 `DIW_VERIFIER_KEY_PEM`；`DIW_FEDERATION_KEY_PEM` 不可更換，否則要重新登錄。
- Play Integrity 與 OPRF 由小主機回應，金鑰不必複製過來；小主機的 `DIW_FEDERATION_SHARE` 要含這兩項。行動自然人憑證簽署綁定 SP 帳號，留在小主機。
- 錢包的「正式服務端」建議仍指向小主機：中繼這類輕量連線若走 Cloud Run，也以整台 4 vCPU 計費。

自己的網域（在第 5 步登錄之前完成）：

1. 用同一個 Google 帳號在 Search Console 驗證根網域。
2. 建立對應並印出要加的 DNS 記錄（子網域是一筆指向 `ghs.googlehosted.com` 的 CNAME）：
   ```sh
   gcloud beta run domain-mappings create --service diw-compute --domain <網址> --region <區域>
   gcloud beta run domain-mappings describe --domain <網址> --region <區域> --format='yaml(status.resourceRecords,status.conditions)'
   ```
3. DNS 在 Cloudflare 時選「僅 DNS」，之後也維持；開啟代理會讓憑證的簽發與更新失敗。
4. 等 `CertificateProvisioned` 變成 `True`（通常約 15 分鐘，最長 24 小時），之後還要幾分鐘才能連線。這段期間紀錄裡大量 `/.well-known/acme-challenge/` 的 302 來自 Google 前端，不是服務端的轉址，不必處理，也不要刪除重建對應。

網域對應是 Google 的預覽功能，只有部分區域可用（含 `asia-east1`）。

費用與注意：

- 從執行個體啟動計費到關閉，最後一個請求之後的閒置時間（最多約 15 分鐘）也算。以 2026 年 12 月的[價格](https://cloud.google.com/run/pricing)，4 vCPU、8 GiB 每小時約 0.32 美元，每月約前 15 小時免費；`minScale` 設 1 約每月 230 美元。
- 小主機的 `/info` 會向下級查詢能力（快取 10 分鐘），也會喚醒 Cloud Run。建議在 Google Cloud 計費頁替這個專案的 Cloud Run 建立「Spend cap enforcement」預算，超過就停止服務到下個月；一般預算只會通知。金額用的是計費帳戶的幣別（台幣帳戶填 10 就是 10 元台幣，約一小時），並以未扣免費額度的金額計算。
- 每次部署新版本都會啟動一台執行個體，閒置關閉前同樣計費；集中修改後再部署。
- 縮到 0 之後的第一次請求可能逾時（小主機讀取下級資料的上限是 3 秒，轉送是 10 秒），約一分鐘後重試。
- 年齡查驗通常由手機驗證，小主機只轉送，不必移到 Cloud Run。要在服務端驗證時，才在 Cloud Run 加 `bonds-age` 與 `DIW_BONDS_AGE_VERIFY=true`；每次冷啟動會重新下載約 0.9 GB 的驗證金鑰。

## 6. 方式四：Cloudflare Containers（不需主機）

Cloudflare Containers 以 Worker 加 Durable Object 轉送到容器，跑的是同一個映像。需要 Workers Paid 方案（每月 5 美元，含 25 GiB-小時記憶體與 375 vCPU-分鐘），閒置後容器休眠，不計執行費用。部署檔在 `deploy/cloudflare/`。

1. 需要 Node.js 20 以上與 Docker（wrangler 以 Docker 重新包裝映像，再推到 Cloudflare 的映像庫）。
2. 編輯 `deploy/cloudflare/Dockerfile`：把 `latest` 換成要部署的版本（或 `<版本>-native`）。
3. 準備 `server.conf`，作法同 Cloud Run 第 2 至 4 步；`DIW_PUBLIC_URL` 為 `https://diw-wallet-server.<帳號子網域>.workers.dev` 或綁定到這個 Worker 的自訂網域。
4. 放入設定並部署（容器的磁碟在重啟後消失，金鑰一定要放在設定裡）：
   ```sh
   cd deploy/cloudflare
   npm install
   npx wrangler login
   npx wrangler secret put SERVER_CONF < ../../server.conf
   npx wrangler deploy
   ```
   名為 `DIW_<鍵>` 的 var 或 secret 會覆寫設定檔中的同名設定。
5. 部署後打開 `<DIW_PUBLIC_URL>/info` 確認功能、`signing.rootSha256` 與 `settingsSha256`。

注意：

- 所有請求都轉到同一個名為 `main` 的執行個體（`max_instances` 為 1）。中繼的兩端必須連到同一個執行個體，不可改成多個。
- 執行個體類型預設 `standard-1`（4 GiB、1/2 vCPU）。TLSNotary 查驗吃 CPU，只開中繼時可改 `basic`（1 GiB、1/4 vCPU）省額度。
- 閒置 `SLEEP_AFTER`（預設 20 分鐘）後休眠，下一個連線需冷啟動（容器 1 至 3 秒，加上 JVM 約 1 秒；原生映像約 0.2 秒）。
- 版型包每次冷啟動都重新下載；台灣出口流量每 GB 0.05 美元（含 500 GB），個人用量通常用不完。

## 7. 小型或較舊的主機（原生證明程式庫）

只有 `zktls`、`oprf`、`zkpassport`、`zkpdf`、`play-integrity`、`bonds_age_verify=true` 與 `verifier_zk=true` 會載入原生證明程式庫；只開 `relay`、`verifier`（不設 `verifier_zk`）、`twfido`、`federation` 時完全不載入，任何 x86_64 Linux 都能跑。需要時依序嘗試：

| 程式庫 | 內容 | 需求 |
| --- | --- | --- |
| 加速版 `linux-x86_64-v3` | 與完整版相同，證明少約 7% 時間 | 與完整版相同，另需 CPU 支援 x86-64-v3（AVX2、BMI2；約 2013 年之後的 Intel、2015 年之後的 AMD，部分低階型號與虛擬 CPU 除外） |
| 完整版 `linux-x86_64` | 全部後端（含 zkPDF、zkPassport 的 Barretenberg） | glibc 2.38 與 libstdc++ 13 以上（Ubuntu 24.04、Debian 13），CPU 支援 x86-64-v2（SSE4.2、POPCNT） |
| 相容版 `linux-x86_64-compat` | TLSNotary、OPRF（也用來算 Play Integrity 的金鑰雜湊）、OpenAC；沒有 zkPDF 與 zkPassport | glibc 2.28 以上（Debian 10、Ubuntu 20.04、RHEL 8），任何 x86_64 CPU，不需 C++ 執行環境 |

- CPU 不支援 x86-64-v3 時不會開啟加速版，直接用完整版。虛擬機的 CPU 型號若設成通用型（例如 QEMU 的 `qemu64`、`kvm64`），主機支援的指令不會露出，要改成 `host` 才用得到加速版。
- zkPDF 與 zkPassport 證明使用程序可用的 CPU 數作為執行緒數，最多 8 個；容器設了 CPU 上限時以上限為準。
- CPU 不支援 x86-64-v2 時不會開啟完整版（否則程序會因非法指令結束），直接改用相容版；glibc 或 libstdc++ 太舊時完整版開不起來，也會改用相容版。
- `diw-server native-check` 不需設定檔，印出實際載入哪一版、有哪些後端，以及其他版本不能用的原因。`/info` 的 `nativeVariant` 也會顯示載入的版本。它在暫存目錄（/tmp）測試；服務本身把原生程式庫與 JNA 的 libjnidispatch.so 都解到 data_dir/native，所以 /tmp 掛載 noexec 的主機上 native-check 失敗而服務正常是可能的。
- 另外自建或下載的程式庫可用 `DIW_NATIVE_LIBRARY=/路徑/libdiw_zk.so` 指定，取代內附的版本。
- 容器映像以 Ubuntu 24.04 為底，主機的 glibc 版本不影響映像內的完整版；CPU 的限制仍然適用。
- 1 GB 主機適合用相容版跑 zkTLS 查驗主機、OPRF 與 Play Integrity；zkPassport 證明需要約 1 至 2 GB、zkPDF 證明約 2.5 至 4 GB 記憶體，不建議放在同一台。

## 8. 原生執行檔（實驗）

CI 另外以 GraalVM native-image 建出原生執行檔：Release 的 `diw-server-<版本>-native`（x86_64 Linux，需要 glibc 2.34 以上，例如 Ubuntu 22.04、Debian 12，任何 x86_64 CPU；更舊的系統請用 JVM 版。啟動時出現「CPU ISA level is lower than required」表示執行檔在 amd64v3 主機上建置，建置的 `checkNativeIsa` 會擋下這種檔案）與映像 `ghcr.io/mctea01/diw-wallet-server:<版本>-native`。功能、設定、資料目錄與指令都和 JVM 版相同，只換掉執行方式：

- 實測（4 核心開發機，只開中繼）：從啟動到 `/healthz` 可回應約 0.17 秒，啟動後 RSS 約 79 MB；JVM 版加類別快取為 0.8 秒、103 MB。冷啟動計費的 Cloud Run、Cloudflare 與 1 GB 主機最有感。
- zkTLS 查驗主機的原生程式庫（tlsn）同樣以 JNA 載入，端對端測試（持有人透過原生服務端完成網頁證明）通過。
- 不用 JVM 時，`JAVA_OPTS` 與類別快取設定沒有作用。systemd 使用時把 `bin/diw-server` 換成原生執行檔即可。
- JVM 版仍是預設，原生版遇到問題時改回同版本的 JVM 映像即可，設定不必改。
- 簽章演算法：BouncyCastle 以反射建立演算法類別，建置時由 `BouncyCastleFeature` 全部登錄。0.5.29（含）以前的原生版缺少這些類別，網頁查驗的電子護照被動驗證與 RFC 3161 時戳一律顯示簽章無效，請更新。`diw-server crypto-check` 不需設定檔，以自製的 SOD（RSA、RSA-PSS、P-256、P-384、brainpool）與時戳檢查實際執行的版本，任何一項失敗就以結束碼 1 結束。

## 9. 臨時證明器下載與執行

Release 附有 `diw-server prover` 可直接執行的版本，原生證明程式庫已含 zkPassport 與 zkPDF 需要的 UltraHonk，以及 zkTLS 需要的 TLSNotary。啟動時終端機會列出這個版本可用的項目：

| 檔案 | 系統 | 需求 |
| --- | --- | --- |
| `diw-server-<版本>-all.jar` | 任何系統（Windows x86_64、macOS Apple silicon、Linux x86_64 與 ARM64） | Java 21 以上 |
| `diw-server-<版本>-windows-x86_64.zip` | Windows 10 以上 | 無 |
| `diw-server-<版本>-macos-aarch64.tar.gz` | macOS 14 以上（Apple silicon） | 無 |
| `diw-server-<版本>-linux-x86_64.tar.gz`、`-linux-aarch64.tar.gz` | Linux | 無 |

```sh
java -jar diw-server-<版本>-all.jar prover   # jar 版
./diw-server prover                          # 原生版（Windows 為 diw-server.exe prover）
```

- 電腦與手機要在同一個內網（或同一個 Tailscale 網路）。程式自動選內網位址，選錯時加 `--address <IP>`；埠預設 8090，可用 `--port` 改。zkTLS 查驗時另開一個隨機的內網埠，防火牆請允許這個程式而不是只開 8090；用 Tailscale 位址時不提供 zkTLS，因為錢包只接受 10.x、172.16 到 31.x 與 192.168.x。
- 第一次執行時 Windows 防火牆與 macOS 會詢問是否允許連入，請只允許私人網路。
- macOS 從瀏覽器下載的原生版未經 Apple 公證，第一次執行前需 `xattr -d com.apple.quarantine diw-server`，或改用 jar 版。
- Windows Terminal（Windows 11 預設）會直接畫出 QR Code；傳統主控台改把 QR Code 存成資料目錄中的 `pairing-code.svg` 並印出路徑，用瀏覽器開啟後掃描，程式結束時刪除。
- 啟動後會下載約 130 MB 的 CRS 到 `DIW_DATA_DIR`（預設 `~/.diw-server`），之後沿用；證明時的記憶體高峰視護照簽章演算法而定，RSA 約 1 GB，P-521 等可到 2 GB。第一次產生 zkPDF 證明時再下載約 100 MB 電路檔，證明時整個程序最多約 4 GB；zkTLS 查驗約 0.5 GB。
- zkTLS 回執以資料目錄的 `prover-signing.pem` 簽發，發行者為 `https://diw-prover.home.arpa`；刪除它下次啟動會產生新的金鑰，先前的回執仍可驗證。
