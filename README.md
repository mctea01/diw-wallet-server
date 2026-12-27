# diw-wallet-server

[DIW MY WALLET](https://github.com/mctea01/my-Bonds-fork-android) 的正式環境服務端。

> 狀態：版本線 0.5（與錢包的 P5 相同，[version.properties](version.properties)），功能都有自動測試，還沒有實機部署的驗收紀錄。下載與映像見[最新穩定版](https://github.com/mctea01/diw-wallet-server/releases/latest)，Release 頁最上方列出各部署方式該用的檔案。做到哪裡、還缺什麼見 [docs/STATUS.md](docs/STATUS.md)。

| 想知道 | 讀這份 |
|---|---|
| 目前狀態、未完成與待驗收 | [docs/STATUS.md](docs/STATUS.md) |
| 怎麼部署（容器、systemd、Cloud Run、Cloudflare、臨時證明器） | [docs/deploy.md](docs/deploy.md) |
| 每個功能要設哪些值、哪些是 secret、常見組合 | [docs/configuration.md](docs/configuration.md) |
| 所有設定鍵與預設值 | [deploy/server.conf.example](deploy/server.conf.example)（由程式產生） |
| 介面、金鑰與信任、部署的設計與理由 | [docs/DESIGN.md](docs/DESIGN.md) |
| 開發規則 | [AGENTS.md](AGENTS.md) |
| Fork 之後要設定什麼 | [docs/fork-setup.md](docs/fork-setup.md) |
| 第三方元件與授權 | [NOTICE](NOTICE)、[LICENSE](LICENSE) |

## 功能

| 功能 | 說明 |
|---|---|
| 中繼（預設） | 讓不在同一網路的兩支手機連線，只轉送端對端加密的資料 |
| `zktls` | zkTLS 查驗主機：以 TLSNotary 查驗持有人對政府查驗頁的網頁證明並簽發回執 |
| `bonds-age` | 與 Bonds 查驗網站相同的年齡查驗 API |
| `verifier` | 網頁查驗端：查驗錢包支援的全部證件（含護照衍生憑證的被動驗證與 Bonds 的戶籍、所得、勞保問答），可掃描 QR Code、直接開啟本錢包或官方 App，或以瀏覽器數位憑證 API 出示；`verifier_zk` 另驗 zkPDF、zkPassport、行動駕照（Longfellow）與年齡的零知識證明，本機沒有 Barretenberg 時可經查驗方同意交給聯盟成員驗算，並可在瀏覽器以 WebAssembly 再驗一次；頁面依瀏覽器語言顯示英文、繁體中文、簡體中文、日文或韓文 |
| `twfido` | 以這台服務端的 SP 帳號做行動自然人憑證簽署 |
| `federation` | OpenID Federation：讓錢包以 Trust Anchor 自動確認這台服務端與它的網頁查驗端；可選用核發 Trust Mark、resolve 端點、歷史金鑰與端點用戶端驗證；成員之間可轉送 Play Integrity、OPRF、zkPassport 證明與 Bonds 年齡查驗（替代錨點、暫時自行回應） |
| `oprf` | zkPassport 加鹽唯一識別碼的本專案 OPRF |
| `play-integrity` | 替錢包解開 Play Integrity 權杖，供 zkPassport 人臉比對的平台完整性等級 |
| `oid4vp` | 手機當查驗方做線上查驗時的轉送信箱 |
| `zkpassport` | 只替自己的錢包產生 zkPassport 證明（建議另一台） |
| `zkpdf` | 只替自己的錢包產生 zkPDF 證明（建議另一台） |
| `diw-server prover` | 不需設定的臨時證明器，在家用電腦以 QR Code 配對 |

每個功能的細節、必填設定與 secret 見 [docs/configuration.md](docs/configuration.md)。

## 快速開始

有一台 VPS、網域已指向它、80 與 443 對外開放時：

```sh
git clone https://github.com/mctea01/diw-wallet-server && cd diw-wallet-server
cp deploy/examples/small-host.conf server.conf   # 或 deploy/server.conf.example
chmod 600 server.conf                            # 填入網址、權杖雜湊與要用的 secret
docker compose up -d
```

打開 `https://<網域>/info` 確認功能與 `settingsSha256`，再到錢包設定的「正式服務端」填入網址與權杖。不用 Docker、沒有主機（Cloud Run、Cloudflare）或主機較舊時見 [docs/deploy.md](docs/deploy.md)。

升級服務端後不必重填設定：`diw-server config-upgrade` 把舊的 `server.conf` 改寫成新版範本的版面，保留原本的值與自己寫的註解，新功能的設定以註解列出並附說明，舊檔留一份 `.bak`。compose 的作法見 [docs/deploy.md](docs/deploy.md) 第 2 節；systemd 與檔案可寫入的安裝會在啟動時自動執行。

## 開發

錢包 repo 以 git submodule 釘選在 `wallet/`，服務端透過 composite build 使用其中的 `core`。建置需要 JDK 21 與 Android SDK；只開中繼時不需要原生程式庫；網頁查驗端的瀏覽器零知識驗證程式由 `web/zk` 以 Node.js 建置（沒有 Node.js 時略過）；zkTLS 查驗主機需要含 `tlsn` 的原生程式庫（`DIW_ZK_NATIVE=require DIW_ZK_FEATURES=tlsn`，需要 Rust 工具鏈），否則 `/healthz` 回 503。

```sh
git submodule update --init
export ANDROID_HOME=/path/to/android-sdk DIW_ZK_NATIVE=skip
./gradlew test installDist distTar   # 在 x86_64 Linux 上，發行檔附 jlink 執行環境（runtime/）
docker build -t diw-wallet-server .  # 只打包 build/install/diw-server
```

原生執行檔需要 GraalVM 25（`GRAALVM_HOME`；21 版編不過 Kotlin 協程）：

```sh
GRAALVM_HOME=/path/to/graalvm-25 ./gradlew nativeCompile   # build/native/nativeCompile/diw-server
docker build -f Dockerfile.native -t diw-wallet-server:native .
```

- 反射與資源設定在 `src/main/resources/META-INF/native-image/`，由 tracing agent 跑完整測試產生：`GRAALVM21_HOME=/path/to/graalvm-21 tools/native-metadata.sh`（agent 需和測試的 Java 21 同版）。新增路由或依賴後重跑並提交結果。
- `./gradlew test -Pdiw.nativeServer=build/native/nativeCompile/diw-server` 讓 zkTLS 端對端測試改對原生執行檔執行。
- 新增或修改設定時改 `ConfigKeys.kt`，再以 `diw-server config-template > deploy/server.conf.example` 重新產生範本；測試會比對兩者。鍵改名時把舊名稱加進 `ConfigKeys.renamed`，舊設定檔才能繼續啟動並由 `config-upgrade` 改成新名稱；不要直接刪除舊鍵。

- 升級錢包版本：在 `wallet/` checkout 新的 commit，提交 submodule 指標的變更，並確認 CI 通過。
- CI 在 [.github/workflows/docker-image.yml](.github/workflows/docker-image.yml)：每次推送與 PR 執行測試，`v*` 標籤時發佈映像與 Release。穩定版用手動的 `Stable release` workflow 發佈，見 [docs/fork-setup.md](docs/fork-setup.md) 的「發佈」。Agent 無法推送 workflow 檔，修改需由有權限的人貼上。

## 授權

Apache-2.0，見 [LICENSE](LICENSE)。第三方元件與各自的授權列在 [NOTICE](NOTICE)；錢包 `core` 與原生程式庫帶進來的元件列在錢包 repo 的 NOTICE。
