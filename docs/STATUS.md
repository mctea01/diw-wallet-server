# 服務端現況

最後更新：2026-12-27（臨時證明器也支援 zkPDF 與 zkTLS；網頁查驗端：zkPassport 不再因開啟 App 中斷、Bonds 自發卡欄位清單、零知識證明可經同意交給聯盟成員驗算、更多零知識選項）。變更細節看 git 紀錄與各列備註。

這一頁是服務端狀態的唯一來源：功能做到哪裡、還缺什麼、哪些等實機驗收。README 只寫功能一覽與快速開始，[deploy.md](deploy.md) 寫部署步驟，[configuration.md](configuration.md) 寫各功能的設定，[DESIGN.md](DESIGN.md) 只寫設計與理由，這些都不記錄進度。錢包本身的狀態見錢包 repo 的 [docs/STATUS.md](https://github.com/mctea01/my-Bonds-fork-android/blob/main/docs/STATUS.md)。

**維護規則：** 會改變狀態的提交或 PR（完成或新增功能、留下未完成項目、部署方式或相依改變）要在同一個 PR 內更新本頁與「最後更新」；規則見 [AGENTS.md](../AGENTS.md)。Fork 之後的設定見 [fork-setup.md](fork-setup.md)。

## 1. 一眼看完

- 版本線 `0.5`（[version.properties](../version.properties)，與錢包相同的規則：修訂號是之後的 commit 數）。上一個標籤是 `v0.4.1`（2026-11-15，當時發行檔仍叫 `diw-server-0.1.0.tar`）；之後的穩定版由 `Stable release` workflow 發佈，發行檔名與標籤一致，見 [fork-setup.md](fork-setup.md) 第 3 節；workflow 已在 main，還沒有發過 0.5 的穩定版。
- 里程碑 S1 到 S4（中繼、zkTLS 查驗主機、發行檔與四種部署方式、zkPDF 證明器）的程式與自動測試都已完成。
- S3 之後加入的可選功能都已在 main：Bonds 年齡查驗主機、網頁查驗端、行動自然人憑證簽署、信任聯盟、本專案 OPRF、Play Integrity、自己的 zkPassport 證明器、臨時證明器、GraalVM 原生執行檔（實驗）；OpenID4VP 轉送信箱在錢包 P5 的 PR 中（見第 4 節）。
- Cloud Run 的運算用設定已實際部署並登錄到常駐主機（2026-12-26，見第 3 節）；其他部署方式沒有實機驗收紀錄，見第 4 節。
- 錢包以 git submodule 釘選在 `wallet/`，釘的是錢包 main 上的 commit（錢包 PR #173 的工具鏈升級：錢包改用 AGP 9.5 與 Gradle 9，服務端引入錢包建置，所以兩邊的 Gradle 要一起升到 9.x）。
- 原生證明程式庫只在 `zktls`、`oprf`、`zkpassport`、`zkpdf`、`play-integrity`、`bonds_age_verify`、`verifier_zk` 啟用時載入。Linux 另附相容版（不含 Barretenberg、glibc 2.28、任何 x86_64 CPU），完整版因 CPU 或 glibc 不能用時自動改用；`diw-server native-check` 顯示結果與原因。CPU 支援 x86-64-v3 時優先用加速版（錢包 PR #258）；證明的執行緒數依可用 CPU 決定，最多 8 個。

## 2. 功能狀態

狀態用語：**可用**（已在 main、有自動測試）、**實驗**（可用但不是預設）、**未做**。

| 功能 | `features` | 狀態 | 測試 | 備註 |
|---|---|---|---|---|
| 中繼 `/zktls/relay/{room}` | `relay`（預設） | 可用 | `ServerTest` | 只轉送端對端加密的資料；超過 `relay_max_frame_kb` 很多的訊框（Ktor 讀取上限）也以「Room limit」結束（2026-11-21 修正，之前誤報「Room expired」） |
| zkTLS 查驗主機與網頁證明回執 | `zktls` | 可用 | `ZkTlsHostTest`（原生 TLSNotary 端對端） | 需要含 `tlsn` 的原生程式庫 |
| Bonds 年齡查驗主機 `/api/zkp/*` | `bonds-age` | 可用 | `BondsAgeTest` | 預設只轉送；轉送模式依查驗方手機送來的 `z` 請求 zkID 6.0.0 或 Bonds 相容證明；主機驗證安裝兩版金鑰並依已安裝的最新版請求，收到 Bonds 相容版時加註提示；每次驗證載入 432 MB 驗證金鑰，不適合 1 GB 主機 |
| 網頁查驗端 `/verify` | `verifier` | 可用 | `VerifierTest`、`StandardVerifierTest`（W3C JWT 憑證端對端、加密回應、數位憑證 API 請求）、`DerivedPresentationTest`（以錢包 core 的持有端出示護照衍生憑證與 Bonds 戶籍問答） | 錢包支援的全部證件：OpenID4VP 1.0 與 DCQL（mdoc、SD-JWT VC、W3C JWT 與 Data Integrity），以 QR Code、直接開啟本錢包或其他皮夾、瀏覽器數位憑證 API（含 ISO 18013-7 附錄 C）出示；數位憑證皮夾卡片與 Bonds 自發卡沿用官方方言，可直接開啟官方 App；`verifier_zk` 時另有行動駕照的 Longfellow 零知識範本。護照衍生憑證附 DG1、DG2、SOD 時重做被動驗證，通過且欄位相符為「機關簽章文件衍生」（2026-12-19 修正：沒有 claims 的 SD-JWT 查詢曾讓 core 拋例外，錢包收到 HTTP 400）；Bonds 的 MyData 問答（戶籍、所得、勞保）帶 `bonds_rule`，只走連結與 QR Code。標準查驗的 X.509 憑證預設是 zkTLS 的簽章金鑰，沒有 zkTLS 時 `/info` 改列查驗憑證的根，錢包加入信任後顯示 T2（2026-12-19 修正：原本另用一把錢包不認得的根，顯示 T3）。`verifier_zk`（可選，需要含 UltraHonk 的原生程式庫）驗 zkPDF 證據與 zkPassport 回應（`VerifierZkTest` 以模擬的 zkPassport 工作階段測試；真實證明的驗證沿用錢包 core 的測試），並提供瀏覽器 WASM 重新驗證（`web/zk` 的 `node --test`，以 Chromium 在頁面 CSP 下實測 bb 6 與 5（確切版本由 package-lock.json 固定）的有效與竄改證明）。2026-12-24：只有還在等持卡人的會話占 `verifier_per_address`（原本已回覆與過期的也算，頁面出現「Too many open sessions」），頁面取消、重來或關閉時結束舊會話，顯示皮夾已取得請求（`scanned`）與皮夾錯誤回應（`access_denied` 等）的原因；欄位依錢包 core 的 `VerifierCatalog` 勾選。五種語言（`VerifierTextTest`；以 Chromium 逐一檢查五種語言的每個選項、等待中與結果畫面的切換）：頁面文字在 `src/main/resources/i18n/`，檢查訊息建置時取自錢包的字串資源；日文與韓文由 AI 翻譯，尚未經母語者校閱。2026-12-27：點頁面連結開啟 App、手機丟棄背景頁面或重新整理都不再結束查驗（原本 `pagehide` 一律取消，zkPassport 因此中斷；以 Chromium 重現與確認），持有人連上後有 30 分鐘；Bonds 自發卡的欄位改為勾選；新增年齡證明、本專案的人臉比對種類與「只接受附零知識證明」；沒有 Barretenberg 的主機可把證明交給聯盟成員驗算，預設每次先說明風險再詢問，也可事先停用或同意（`ZkProofForwardingTest`，含真實的 bb 6、bb 5 證明，需要完整版原生程式庫） |
| 行動自然人憑證簽署 `/twfido/sign` | `twfido` | 可用；沒有以真實 SP 帳號驗收 | `TwFidoHostTest`（本機模擬的內政部服務） | 需要內政部核發的 SP 帳號 |
| 信任聯盟（OpenID Federation 1.0） | `federation` | 可用 | `FederationTest` | 可當下級，也可當上級 |
| 聯盟內請求代理（`play-integrity`、`oprf`、`zkpassport`、`bonds-age`、`zk-verify`） | `federation_forward`、`federation_share`、`federation_forward_order` | 可用；`zkpassport` 的登錄與能力查詢已在實際部署確認（2026-12-26），轉送的證明工作與其他功能未驗證 | `FederationLoadTest`、`IntegrityHostTest`、`FederationTest` | 成員轉給分享該功能的下級或錨點，工作與工作階段固定到同一台；新請求依成員回報的負載交給最空的一台，滿載換下一台（舊版成員不回報負載，仍可混用），負載只有成員看得到；預設本機有的功能本機回應，滿載時才交給聯盟；`federation` 順序時 Play Integrity、OPRF 由錨點分配，指派給請求端時只回簽章指派；回應一律簽章，轉交時附原始簽章與下級聲明；替代錨點依序嘗試，都失敗時本機有該功能（只限 Play Integrity、OPRF）才暫時自行回應；`/info` 的 `federation.capabilities` 列出聯盟總能力；錢包尚未核對回應簽章；zkTLS、網頁查驗端、中繼、轉送信箱、行動自然人憑證綁定服務端金鑰不代理；原生執行檔的 reachability metadata 未重新產生 |
| 本專案 OPRF `/oprf/v1/*` | `oprf` | 可用 | `OprfHostTest` | 需要含 `oprf` 的原生程式庫 |
| Play Integrity `/integrity/v1/*`（zkPassport 官方 Android 人臉比對電路的平台完整性等級） | `play-integrity` | 可用；2026-12-27 實機權杖已能解開並通過檢查，用它產生的證明待重測 | `IntegrityHostTest` | Cloud 專案編號與兩把金鑰只放 secret，`/info` 只列金鑰雜湊；需要原生程式庫算雜湊（自錢包 PR #209 起只需 `oprf`，相容版即可）；使用者要在 Play Console 下載回應加密金鑰並設定；`play_integrity_public` 可讓其他人的錢包免權杖使用（預設關）；`play_integrity_upstream` 讓沒有金鑰的服務端不經聯盟轉給公開模式的服務端（上游以這台的位址計次） |
| 自己的 zkPassport 證明器 `/zkpassport/v1/jobs` | `zkpassport` | 可用 | `ZkPassportHostTest`、`ZkPassportClientInteropTest` | 需要含 `zkpdf` 的原生程式庫；1 GB 主機可能不夠；本專案 FaceMatch（手機比對並簽署後轉送）的金鑰證明版電路由錢包 release `zkpassport-facematch-v1` 提供（2026-11-15 已發佈）；2026-12-10 起電路版本依鏈上電路註冊表的最新根選擇（內建 0.23.0 為退回版本）；2026-12-27 修正平台完整性人臉比對以 `acir_input` 失敗（錢包 PR #262：兩張以上中繼憑證的鏈、Google 簽章的高 s 值），轉送時實際證明的那一台要更新 |
| OpenID4VP 轉送信箱 `/oid4vp/v1/*` | `oid4vp` | 可用 | `Oid4vpMailboxTest`（以錢包 core 的用戶端對路由） | 手機查驗方的線上查驗；只轉存加密回應。不含在 `relay` 裡，P5 以前設定的服務端要在 `features` 加上 `oid4vp`（需要 `oid4vp_token_sha256` 或 `zktls_token_sha256`），否則錢包的「經服務端轉送」會被拒（錢包現在會先讀 `/info` 並說明） |
| 臨時證明器 `diw-server prover` | 指令 | 可用；2026-12-27 起同一次配對可用於 zkPassport、zkPDF 與 zkTLS。同日在 4 CPU 的開發機以錢包 core 的配對用戶端經 TLS 前端走完：zkPDF 真實證明（手機版電路）59 秒並在錢包端驗證通過，zkTLS 真實查驗並取得回執。尚未以手機驗收 | `ProverPairingTest`、`PairedProverTest`、`ZkPassportClientInteropTest` | 內網限定、一次性 QR 配對；實際可用的項目看原生程式庫，下載版自 `prover.yml` 加入 `tlsn`（2026-12-27）後的發佈起有 zkTLS |
| 健康檢查與版本資訊 `/healthz`、`/info` | 固定 | 可用 | `ServerTest`、`ConfigTest` | |
| 舊版設定檔升級 `diw-server config-upgrade` | 指令；啟動時自動（`config_upgrade`） | 可用；沒有在實際主機上升級過 | `ConfigUpgradeTest` | 保留值與使用者註解、列出新設定、留 `.bak`；systemd 靠服務檔的 `ExecStartPre`（舊服務檔要重新複製），compose 與雲端平台要手動執行，見 [deploy.md](deploy.md) 第 2 節 |
| 原生程式庫按需載入與 Linux 相容版 | `native_library` | 可用；在 Debian 10、11、12 與 Ubuntu 22.04 容器實測改用相容版並載入 TLSNotary，zkTLS 端對端測試以相容版通過；沒有在不支援 x86-64-v2 的實體 CPU 上驗證 | `ServerTest`、`ZkTlsHostTest` | 相容版沒有 zkPDF 與 zkPassport；完整版需要 glibc 2.38 與 libstdc++ 13 |
| GraalVM 原生執行檔與 `-native` 映像 | | 實驗；v0.4.1 的 x86_64 版在 ubuntu-26.04 上建置，被標記需要 x86-64-v3，較舊的 CPU 啟動時出現「CPU ISA level is lower than required」（使用者 VPS 實際遇到）。`nativeCompile` 之後的 `checkNativeIsa` 現在擋下這種執行檔。建置參數含 `--enable-native-access=ALL-UNNAMED`，JNA 呼叫 `System.load` 時不再出現 GraalVM 25 的受限方法警告；`-H:+AddAllCharsets` 收入所有字元集，Windows 版啟動時不再出現 JNA 的 Cp1252 字元集警告（待 Windows 實機確認）。JNA 原本把 libjnidispatch.so 解到 /tmp，/tmp 為 noexec 時載入失敗（「Could not initialize class com.sun.jna.NativeLibrary」，JVM 版也一樣），現在未設 `jna.tmpdir` 時改用 data_dir/native。0.5.19 以前的原生版缺 zkTLS 回執回呼的反射設定（tracing agent 只錄到測試走到的回呼），持有者要求保存查詢結果時查驗失敗；2026-12-11 起 UniFFI 綁定的設定由錢包 core 從綁定產生並隨 jar 提供。0.5.29（含）以前的原生版缺 BouncyCastle 以反射建立的演算法類別（只有 RSA SHA-256 一種），電子護照 SOD 與 RFC 3161 時戳的簽章驗證一律失敗；2026-12-24 起建置時由 `BouncyCastleFeature` 登錄全部演算法，`diw-server crypto-check` 以自製的 SOD 與時戳檢查（修正前 7 項全部失敗，修正後全部通過）| zkTLS 端對端測試（含網頁證明回執）可改對原生執行檔執行，`NativeMetadataTest` 檢查綁定設定；`checkNativeIsa` 以 v0.4.1 執行檔驗證會失敗 | JVM 版仍是預設；workflow 的 x86_64 Linux 原生工作已改用 ubuntu-24.04，CI 建出的原生執行檔可通過檢查 |
| 自己的 zkPDF 證明器 `/v1/zkpdf/jobs`（S4） | `zkpdf` | 可用；2026-12-26 在 4 CPU 的開發機以錢包 core 的遠端用戶端送出樣本文件，手機版電路 53 秒、桌面版 75 秒，錢包端驗證通過，整個程序的記憶體峰值約 4 GB；尚未以手機驗收 | `ZkPdfHostTest`（模擬引擎） | 需要含 `zkpdf` 的原生程式庫；啟動時下載約 200 MB 電路檔；2026-12-27 修正取消後狀態可能短暫變回 `running` 或變成 `done`（證明引擎不能立刻停下，也造成 CI 偶發失敗）；預設沿用 `zkpassport` 的權杖；不在聯盟內轉送，錢包的自架主機直接填這台；GraalVM 原生執行檔未測試 |

## 3. 部署與發佈

| 方式 | 檔案 | 狀態 |
|---|---|---|
| 容器（compose 加 Caddy） | `compose.yaml`、`Dockerfile`、`deploy/caddy` | 檔案與文件齊備；映像只有 amd64 |
| 不用容器（systemd） | `deploy/systemd`、Release 的 tar（附 jlink 執行環境，x86_64 Linux，glibc 2.28 以上） | 檔案與文件齊備；原生執行檔需要 glibc 2.34 以上 |
| Google Cloud Run | `deploy/cloudrun/service.yaml`（完整服務）、`deploy/cloudrun/compute.yaml`（聯盟的重運算，也可加上全部功能） | 檔案與文件齊備；運算用設定已於 2026-12-26 以 0.5.40 部署到 Cloud Run（自己的網域），登錄到常駐小主機後，小主機的 `/info` 顯示 `zkpassport` 可用；尚未以真實護照產生證明，完整服務用的 `service.yaml` 未驗收 |
| Cloudflare Containers | `deploy/cloudflare` | 檔案與文件齊備 |
| 臨時證明器下載（jar 與各系統的原生版） | `.github/workflows/prover.yml` | workflow 已在 main；推標籤時附加到 Release，也可手動執行取得 Artifact |
| 穩定版發佈 | `tools/stable-release.sh`、`tools/release-notes.py`、`.github/workflows/stable-release.yml` | 腳本與 workflow 都在 main，尚未實際發佈；換版本線需要 secret `RELEASE_TOKEN` |
| Windows 程式碼簽章 | `tools/windows-sign.ps1` | 在本機以 YubiKey 簽署 Release 的 Windows 原生證明器（資料夾內含子資料夾的所有 .exe、.dll，簽完確認沒有遺漏）與 jar 內的 Windows 原生程式庫並傳回；尚未在 Windows 實際執行過 |

所有方式讀同一份 `server.conf`（`deploy/server.conf.example` 由程式產生，測試會比對）；升級服務端後以 `diw-server config-upgrade` 把舊檔改成新版範本，不必重新設定。CI 在每次推送與 PR 執行測試，`v*` 標籤時才發佈映像與 Release；Release 內文最上方列出各部署方式該用的檔案，下面是變更。

## 4. 未完成與待驗收

未完成：

- 待合併的相依更新：GitHub Action 的版本與 digest（PR #31、#32、#39、#40），屬 workflow 檔，需由使用者合併。
- 穩定版發佈 workflow 貼上後的第一次實際發佈（尚未執行過）。
- 完整版 Linux 程式庫改以 Zig 與靜態 libc++ 建置（錢包 `DIW_ZK_LINUX_LIBCXX=1`），讓 zkPassport 等完整功能也能在舊系統使用；預設尚未開啟，見錢包 STATUS。
- GraalVM 原生執行檔的 glibc 下限（2.34）沒有降低；舊系統請用 JVM 版。
- `docker-image.yml` 的 `native` 與 `prover.yml` 的 `linux-x86_64`（`library`、`native`）要從 `ubuntu-latest` 改成 `ubuntu-24.04`：ubuntu-26.04 runner 用 amd64v3 套件，C 啟動檔把執行檔標成 x86-64-v3，程式庫也會連到 glibc 2.43。Workflow 已由使用者貼上。
- GraalVM 原生執行檔只有 zkTLS 查驗（含回執）有端對端測試；其他需要原生程式庫的功能（`oprf`、`play-integrity`、`zkpassport`、`zkpdf`、`bonds_age_verify`）沒有對原生執行檔測試過。UniFFI 綁定的設定已完整，但這些功能自己的反射需求仍只靠 tracing agent。
- OpenID4VP 轉送信箱：新增路由後的 GraalVM 原生中繼資料（`tools/native-metadata.sh`，需 GraalVM 21）尚未重新產生，原生執行檔版可能缺少這組路由用到的反射設定。
- 網頁查驗端的新路由（`/api/zkpassport/sessions/{id}/forward`、`/api/vp/sessions/{id}/forward`、`/verify/age/qr.svg`、`/api/zkp/sessions/{id}/cancel`、`/zk/v1/verify`）與 Longfellow：GraalVM 原生中繼資料尚未重新產生，原生執行檔未測試。

待實機驗收（由部署的人執行，沒有紀錄）：

- 在 `MemoryMax=900M` 的 cgroup 中以容器為主機跑完整的 zkTLS 查驗，記錄記憶體峰值。
- 乾淨 VPS 依 [deploy.md](deploy.md) 部署：Caddy 取得憑證、手機可連線。
- Cloud Run 與 Cloudflare Containers 的實際部署。
- 以真實的內政部 SP 帳號完成行動自然人憑證簽署。
- 自己的 zkPassport 證明器與臨時證明器搭配實體護照與手機，含 FaceMatch 的真實金鑰證明憑證鏈。
- 手機以「送到自架主機產生」取得服務端的 zkPDF 證明。
- 兩台手機透過 OpenID4VP 轉送信箱完成線上查驗。
- 網頁查驗端的 `verifier_zk`：以完整版原生程式庫對真實的文件衍生憑證（zkPDF）與 zkPassport 回應（官方 App 與本錢包）驗證，並在 Chrome、Safari、Firefox 執行瀏覽器 WASM 重新驗證。
- 網頁查驗端把證明轉交聯盟成員（`zk-verify`）：VPS 用相容版、Cloud Run 驗算，以真實的 zkPDF 與 zkPassport 回應走完詢問、同意與結果；年齡證明由成員查驗；手機瀏覽器點連結開啟 zkPassport App 後回到頁面。
- 網頁查驗端以實際皮夾出示：本錢包、EUDI 參考皮夾與 Multipaz 皮夾掃描或直接開啟、Chrome／Safari 的數位憑證 API（含附錄 C 的 mdoc）；本錢包出示真實護照衍生憑證（台灣 CSCA）與 Bonds 戶籍問答。自動測試以模擬持卡人涵蓋 W3C JWT 憑證，以錢包 core 的持有端涵蓋護照衍生憑證（測試 CSCA）與 Bonds 戶籍問答，mdoc 與附錄 C 回應的驗證沿用錢包 core 的測試。
- 臨時證明器在真正的 Windows、macOS 與 Linux ARM64 上執行，並以手機配對後產生 zkPDF 證明與 zkTLS 查驗（含防火牆允許隨機的內網埠）。
- 在實際主機上升級舊設定檔：systemd 服務檔的 `ExecStartPre`（`-+` 前綴與 `env -u`）、compose 的 `config-upgrade` 指令與原生執行檔版。
- 相容版程式庫在使用者 1 GB VPS（以 `diw-server native-check` 確認）與不支援 x86-64-v2 的 CPU 上執行。

## 5. 外部條件

- 行動自然人憑證簽署需要內政部核發的 SP 帳號；開發者沒有。
- Cloudflare Containers 需要 Workers Paid 方案。
- Agent 不能推送 `.github/workflows/`，workflow 的修改要由有權限的人貼上。

## 6. 相依版本

| 項目 | 版本 |
|---|---|
| Kotlin、Ktor（CIO）、coroutines、serialization | 2.4.21、3.6.2、1.11.0、1.13.0 |
| Gradle、GraalVM 建置外掛 | 9.9.3（錢包的 AGP 9.5 需要 Gradle 9）、0.11.5 |
| Bouncy Castle | 1.87（與錢包相同） |
| JDK | 21（jlink 執行環境）；原生執行檔用 GraalVM Community 25 |
| 錢包 `core` 與原生程式庫 | submodule `wallet/` 釘選的 commit |
| 網頁查驗端的瀏覽器驗證程式 | `@aztec-foundation/bb.js` 6.2.0、`@aztec/bb.js` 5.3.0、esbuild 0.25.12（`web/zk/package-lock.json`；主版本與錢包原生程式庫的 Barretenberg 一致，原生為 6.0.0 與 5.0.0） |
| CI 建置的原生功能 | 映像：`openac,tlsn,oprf,zkpdf,bb5`；臨時證明器：`zkpdf,bb5`（workflow 貼上後為 `zkpdf,bb5,tlsn`）；Linux 相容版去掉 `zkpdf,bb5`（保留 `oprf`） |
| Linux 相容版的建置工具 | Zig 0.14.1（錢包 `zkpdf-prover/tools/zig.py` 釘選雜湊）、cargo-zigbuild 0.20.1 |

版本以 `gradle/libs.versions.toml` 與 submodule 指標為準；升級由 Renovate 開 PR。
