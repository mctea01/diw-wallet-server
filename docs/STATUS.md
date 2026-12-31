# 服務端現況

最後更新：2026-12-31（年齡查驗：持有人連線中斷後重送同一份證明，得到原本的判定）。

性質：現行。這一頁是服務端狀態的唯一來源：做到哪裡、還缺什麼、哪些等實機驗收。其他文件不記錄進度；變更經過看 git 紀錄。錢包的狀態見錢包 repo 的 [docs/STATUS.md](https://github.com/mctea01/my-Bonds-fork-android/blob/main/docs/STATUS.md)。

**維護規則：** 會改變狀態的提交或 PR（完成或新增功能、留下未完成項目、部署方式或相依改變）要在同一個 PR 更新本頁：直接改寫舊內容，不累加日期與經過，並把「最後更新」換成這次的日期與一句話。完整規則見 [AGENTS.md](../AGENTS.md)。

## 1. 一眼看完

- 版本線 `0.5`（[version.properties](../version.properties)，規則與錢包相同：修訂號是之後的 commit 數），已發佈的版本見 [Releases](https://github.com/mctea01/diw-wallet-server/releases)。
- 規劃的功能都已完成並有自動測試；主要缺的是實機驗收（第 4 節）。
- 已在實際部署使用：常駐小主機，以及登錄在它底下的 Cloud Run 運算主機。
- 錢包以 git submodule 釘選在 `wallet/`，指向錢包 main 上的 commit。

## 2. 功能狀態

狀態用語：**可用**（在 main、有自動測試）、**實驗**（可用但不是預設）。功能說明與設定見 [configuration.md](configuration.md)。

| 功能 | `features` | 狀態 | 測試 | 限制與待驗收 |
|---|---|---|---|---|
| 中繼 | `relay` | 可用 | `ServerTest` | |
| zkTLS 查驗主機與網頁證明回執 | `zktls` | 可用 | `ZkTlsHostTest`（原生 TLSNotary 端對端） | |
| Bonds 年齡查驗主機 | `bonds-age` | 可用 | `BondsAgeTest` | 主機驗證每次載入 432 MB 驗證金鑰，不適合 1 GB 主機 |
| 網頁查驗端 | `verifier` | 可用 | `VerifierTest`、`StandardVerifierTest`、`DerivedPresentationTest`、`VerifierTextTest` | 尚未以各家實際皮夾驗收；日文與韓文由 AI 翻譯，未經母語者校閱 |
| 網頁查驗端的零知識證明 | `verifier_zk` | 可用 | `VerifierZkTest`、`ZkProofForwardingTest`、`web/zk` 的 `node --test` | 尚未以真實的 zkPDF 與 zkPassport 回應驗收 |
| 行動自然人憑證簽署 | `twfido` | 可用 | `TwFidoHostTest`（模擬的內政部服務） | 沒有以真實 SP 帳號驗收 |
| 信任聯盟 | `federation` | 可用 | `FederationTest`、`FederationOptionsTest` | 登錄已在實際部署確認；`/verify` 金鑰經聯盟信任、更換金鑰與選用功能尚未。錢包要用含這些功能的版本 |
| 聯盟內轉送 | `federation_forward`、`federation_share` | 可用 | `FederationLoadTest`、`IntegrityHostTest`、`FederationTest`、`ZkProofForwardingTest` | 能力查詢已在實際部署確認，轉送的工作尚未；錢包尚未核對回應簽章 |
| 本專案 OPRF | `oprf` | 可用 | `OprfHostTest` | |
| Play Integrity | `play-integrity` | 可用 | `IntegrityHostTest` | 實機權杖已能解開並通過檢查，用它產生的證明待重測 |
| 自己的 zkPassport 證明器 | `zkpassport` | 可用 | `ZkPassportHostTest`、`ZkPassportClientInteropTest` | 尚未以真實護照驗收；1 GB 主機可能不夠 |
| 自己的 zkPDF 證明器 | `zkpdf` | 可用 | `ZkPdfHostTest`（模擬引擎） | 開發機以樣本文件實測通過（4 CPU：手機版電路 53 秒、桌面版 75 秒，記憶體峰值約 4 GB），尚未以手機驗收 |
| OpenID4VP 轉送信箱 | `oid4vp` | 可用 | `Oid4vpMailboxTest` | 尚未以兩台手機驗收 |
| 臨時證明器（zkPassport、zkPDF、zkTLS） | `diw-server prover` | 可用 | `ProverPairingTest`、`PairedProverTest`、`ZkPassportClientInteropTest` | 尚未在真正的 Windows、macOS 與 Linux ARM64 上執行；zkPDF 與 zkTLS 尚未以手機驗收；`prover.yml` 加入 `tlsn` 之前發佈的下載版沒有 zkTLS |
| 健康檢查與版本資訊 | 固定 | 可用 | `ServerTest`、`ConfigTest` | |
| 舊版設定檔升級 | `diw-server config-upgrade` | 可用 | `ConfigUpgradeTest` | 沒有在實際主機上升級過 |
| Linux 相容版原生程式庫 | 自動選擇 | 可用 | `ServerTest`、`ZkTlsHostTest` | 在 Debian 10 至 12 與 Ubuntu 22.04 容器實測；沒有在不支援 x86-64-v2 的實體 CPU 上驗證 |
| GraalVM 原生執行檔與 `-native` 映像 | 另外的檔案 | 實驗 | zkTLS 端對端測試可改對它執行；`NativeMetadataTest`、`checkNativeIsa`、`diw-server crypto-check` | 其他需要原生程式庫的功能沒有對它測試過（第 4 節） |

## 3. 部署與發佈

步驟見 [deploy.md](deploy.md)。

| 方式 | 檔案 | 驗收 |
|---|---|---|
| 容器（compose 加 Caddy） | `compose.yaml`、`Dockerfile`、`deploy/caddy` | 沒有紀錄；映像只有 amd64 |
| systemd | `deploy/systemd`、Release 的 tar | 沒有依文件從頭安裝的紀錄 |
| Google Cloud Run | `deploy/cloudrun/service.yaml`（完整服務）、`compute.yaml`（重運算，也可加上全部功能） | `compute.yaml` 已部署並登錄到常駐小主機；`service.yaml` 沒有紀錄 |
| Cloudflare Containers | `deploy/cloudflare` | 沒有紀錄 |
| 臨時證明器下載 | `.github/workflows/prover.yml` | 隨標籤附加到 Release |
| 發佈 | `v*` 標籤觸發；`tools/stable-release.sh`、`stable-release.yml`、`tools/release-notes.py` | 推標籤的發佈已多次使用；手動的 `Stable release` workflow 還沒執行過 |
| Windows 程式碼簽章 | `tools/windows-sign.ps1` | 沒有在 Windows 實際執行的紀錄 |

## 4. 未完成與待驗收

未完成：

- 完整版 Linux 程式庫改以 Zig 與靜態 libc++ 建置（錢包 `DIW_ZK_LINUX_LIBCXX=1`），讓 zkPassport 與 zkPDF 也能在舊系統使用；預設尚未開啟，見錢包 STATUS。
- GraalVM 原生執行檔：
  - `oprf`、`play-integrity`、`zkpassport`、`zkpdf`、`bonds_age_verify` 與 Longfellow 沒有對它測試過。
  - 轉送信箱、聯盟內轉送、聯盟選用功能與網頁查驗端轉交證明的路由加入後，反射設定（`tools/native-metadata.sh`，需 GraalVM 21）尚未重新產生。
  - glibc 下限仍是 2.34，舊系統請用 JVM 版。

待實機驗收（由部署的人執行）：

- 部署：乾淨 VPS 依文件安裝（Caddy 取得憑證、手機可連線）、Cloud Run 的 `service.yaml`、Cloudflare Containers、`MemoryMax=900M` 內跑完整 zkTLS 查驗並記錄記憶體峰值。
- 升級舊設定檔：systemd 的 `ExecStartPre`、compose 的指令與原生執行檔版。
- 相容版程式庫：1 GB VPS 與不支援 x86-64-v2 的 CPU。
- 網頁查驗端：本錢包、EUDI 參考皮夾與 Multipaz 皮夾掃描或直接開啟；Chrome 與 Safari 的數位憑證 API（含附錄 C 的 mdoc）；真實的護照衍生憑證與 Bonds 戶籍問答。
- 網頁查驗端的零知識證明：真實的 zkPDF 與 zkPassport 回應（官方 App 與本錢包）、各瀏覽器的 WebAssembly 重新驗證、小主機轉交聯盟成員驗算，以及手機點連結開啟 zkPassport App 後回到頁面。
- 信任聯盟：錢包加入服務端時一併信任聯盟、`/verify` 經聯盟顯示為可信、更換 Trust Anchor 金鑰時的彈窗、選用功能。
- 自己的 zkPassport 證明器與臨時證明器：實體護照與手機，含 FaceMatch 的真實金鑰證明憑證鏈。
- 自己的 zkPDF 證明器：手機以「送到自架主機產生」取得證明。
- 臨時證明器：手機配對後產生 zkPDF 證明與 zkTLS 查驗，含防火牆允許隨機的內網埠。
- 轉送信箱：兩台手機完成線上查驗。
- 行動自然人憑證：真實的內政部 SP 帳號。

## 5. 外部條件

- 行動自然人憑證簽署需要內政部核發的 SP 帳號；開發者沒有。
- Cloudflare Containers 需要 Workers Paid 方案。
- Agent 不能推送 `.github/workflows/`，workflow 的修改要由有權限的人貼上。

## 6. 相依版本

| 項目 | 版本 |
|---|---|
| Kotlin、Ktor（CIO）、coroutines、serialization | 2.4.21、3.6.3、1.11.0、1.13.0 |
| Gradle、GraalVM 建置外掛 | 9.9.4（錢包的 AGP 9.5 需要 Gradle 9）、0.11.5 |
| Bouncy Castle | 1.87（與錢包相同） |
| JDK | 21（jlink 執行環境）；原生執行檔用 GraalVM Community 25 |
| 錢包 `core` 與原生程式庫 | submodule `wallet/` 釘選的 commit |
| 網頁查驗端的瀏覽器驗證程式 | `@aztec-foundation/bb.js` 6.2.0、`@aztec/bb.js` 5.3.0、esbuild 0.28.2（`web/zk/package-lock.json`；主版本與錢包原生程式庫的 Barretenberg 一致，原生為 6.0.0 與 5.0.0） |
| CI 建置的原生功能 | 映像：`openac,tlsn,oprf,zkpdf,bb5`；臨時證明器：`zkpdf,bb5,tlsn`；Linux 相容版去掉 `zkpdf,bb5`（保留 `oprf`） |
| Linux 相容版的建置工具 | Zig 0.14.1（錢包 `native/zkpdf-prover/tools/zig.py` 釘選雜湊）、cargo-zigbuild 0.20.1 |

版本以 `gradle/libs.versions.toml` 與 submodule 指標為準；升級由 Renovate 開 PR。
