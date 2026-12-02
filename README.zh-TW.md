# secure-enclave-ssh-key (`se-ssh-key`)

[English](README.md) | [繁體中文](README.zh-TW.md) | [線上文件 (GitHub Pages)](https://yongjhih.github.io/secure-enclave-ssh-key/) | [覆蓋率報告 (covpages)](https://yongjhih.github.io/secure-enclave-ssh-key/covpages/)

[![Coverage](https://yongjhih.github.io/secure-enclave-ssh-key/covpages/badge.svg)](https://yongjhih.github.io/secure-enclave-ssh-key/covpages/)
[![Devcontainer](https://img.shields.io/badge/devcontainer-ready-blue.svg)](.devcontainer/README.md)
[![Docker](https://img.shields.io/badge/docker--wrapper-ready-informational.svg)](docs/DOCKER.md)

**以 macOS Apple Secure Enclave（ECDSA NIST P-256）打造的「純簽章（Signing-Only）」OpenSSH 金鑰與 Git 簽章工具 —— 具備硬體上限 5 分鐘自動簽章視窗、Touch ID / WebAuthn Passkey 驗證，且完全不暴露 `SSH_AUTH_SOCK`。**

- **純簽章隔離（不開放 `SSH_AUTH_SOCK`）**：刻意**不實作** OpenSSH 認證代理協議，專為「禁用 SSH Clone 內部 Repo（強制走 HTTPS + SSO/Token），但需要硬體級 Git Commit / Tag 簽章驗證」的企業與開發流程設計。底層簽章引擎亦強制檢查 `SSHSIG` 前綴，從密碼學層面杜絕金鑰被誤用於 SSH 登入或 Clone。
- **私鑰鎖定於硬體**：私鑰由 Apple Secure Enclave 硬體生成，**永遠無法匯出**；磁碟上僅保存由硬體 UID 加密的不透明 token（`~/.se-ssh-key/key.se`，權限 `0600`）。
- **100% 標準 OpenSSH（`RFC 5656` + `PROTOCOL.sshsig`）**：輸出標準 `ecdsa-sha2-nistp256` 公鑰、`allowed_signers` 與 `-----BEGIN SSH SIGNATURE-----` 簽章，可由 `ssh-keygen -Y verify`、`git verify-commit`、`git verify-tag` 與 GitHub / GitLab **Verified** 標章原生驗證。
- **嚴格 ≤ 5 分鐘自動簽章視窗**：在有效視窗內無縫自動簽章（上限嚴格對齊 macOS `LATouchIDAuthenticationMaximumAllowableReuseDuration` = `300s`），逾時或執行 `se-ssh-key lock` 即自動失效。
- **Touch ID + WebAuthn/FIDO2 Passkey**：支援 macOS Touch ID / Apple Watch / 系統密碼，以及 WebAuthn/FIDO2 Passkey（iCloud 鑰匙圈、1Password、YubiKey），零第三方依賴且**無需 Apple Developer 開發者憑證**。

---

## 架構概覽

```text
git commit -S / git tag -s  （傳輸層維持 HTTPS + SSO / Token）
   │  (-Y sign -n git -f ~/.se-ssh-key/id_ecdsa.pub <buffer>)
   ▼
se-ssh-key CLI ──(-Y verify / 其他金鑰)──▶ 系統 ssh-keygen (/usr/bin/ssh-keygen)
   │  (透過 ~/.se-ssh-key/agent.sock 傳送 SSHSIG 待簽資料，0600 + UID 檢查)
   │  (不提供 SSH_AUTH_SOCK — ssh / git clone 完全看不到此金鑰)
   ▼
se-ssh-key agent（強制檢查 "SSHSIG" 前綴 + 嚴格 <= 300s 硬體 TTL）
   ├─ 有效視窗內？ ───────────▶ 直接於 Apple Secure Enclave 內執行 ECDSA P-256 簽章
   └─ 已鎖定 / 逾時 (>5m)？ ──▶ 觸發 Touch ID 及/或 WebAuthn Passkey 重新啟用
                                  └─ 快取 LAContext <= 300s，逾時自動失效
   ▼
-----BEGIN SSH SIGNATURE----- ──▶ git commit ──▶ GitHub / GitLab Verified ✅
```

---

## 快速開始

### 1. 編譯與安裝（macOS 13+，Apple Silicon / T2 Secure Enclave）

```bash
git clone https://github.com/yongjhih/secure-enclave-ssh-key.git
cd secure-enclave-ssh-key
swift build -c release
mkdir -p ~/.local/bin
install -m 755 .build/release/se-ssh-key ~/.local/bin/se-ssh-key
```

確認 `~/.local/bin` 已加入你的 `PATH`。

### 2. 初始化 Secure Enclave SSH 簽章金鑰並設定 Git

```bash
# 嚴格硬體 .userPresence 模式（預設 TTL：300 秒 = 5 分鐘）
se-ssh-key init --setup-git

# 或混合模式（可用 Touch ID 或獨立 Passkey 解鎖簽章視窗）
se-ssh-key init --auth-mode hybrid --setup-git
```

### 3. 上傳公鑰至 GitHub / GitLab（務必選擇 **Signing Key**）

```bash
se-ssh-key export-public | gh ssh-key add --type signing -t "Mac Secure Enclave" -
```

或將 `se-ssh-key export-public` 貼到 **GitHub → Settings → SSH and GPG keys → New SSH key → Key type: Signing Key**（GitLab 則選 **Usage type: Signing**）。

### 4. （選用）強制內部 Repo 改走 HTTPS Clone

在 `~/.gitconfig` 加入以下設定，確保即使複製到 `git@` 網址也強制走 HTTPS：

```ini
[url "https://github.com/"]
    insteadOf = git@github.com:
    insteadOf = ssh://git@github.com/
```

### 5. 簽章與驗章

```bash
git commit -m "Signed by Apple Secure Enclave"
git verify-commit HEAD

git tag -s v0.1.0 -m "Release v0.1.0"
git verify-tag v0.1.0

# 獨立檔案簽章與驗章（相容 ssh-keygen -Y verify）
se-ssh-key sign -n release artifact.tar.gz
se-ssh-key verify -n release -s artifact.tar.gz.sig artifact.tar.gz
```

---

## 常用指令一覽

| 指令 | 說明 |
| :--- | :--- |
| `se-ssh-key init [options]` | 產生 Secure Enclave P-256 SSH 簽章金鑰（`--email`、`--comment`、`--auth-mode touchid\|hybrid`、`--ttl 1..300`、`--setup-git`、`--force`） |
| `se-ssh-key status` | 顯示金鑰指紋、Agent 狀態、驗證模式、Passkey 狀態與剩餘解鎖秒數 |
| `se-ssh-key unlock [--touchid\|--passkey]` | 手動啟用簽章視窗（最長 300 秒） |
| `se-ssh-key lock` | 立即鎖定並失效目前 `LAContext` / Session |
| `se-ssh-key export-public` | 輸出標準 OpenSSH 公鑰（`ecdsa-sha2-nistp256 ...`） |
| `se-ssh-key export-allowed-signers` | 輸出 `allowed_signers` 設定行，供本機或團隊驗章使用 |
| `se-ssh-key sign [-n <ns>] [--hash sha512\|sha256] [<file>]` | 對檔案或 stdin 產生標準 `SSHSIG` 簽章 |
| `se-ssh-key verify -s <sigfile> [-n <ns>] [<file>]` | 使用原生 CryptoKit 驗證 `SSHSIG` 簽章 |
| `se-ssh-key passkey register\|auth\|remove` | 透過本機 ephemeral `http://localhost:<port>` 註冊、測試或移除 WebAuthn/FIDO2 Passkey |
| `se-ssh-key config [--ttl 1..300] [--prefer-auth touchid\|passkey]` | 調整自動簽章視窗秒數與預設啟用方式 |
| `se-ssh-key setup-git [--global\|--local] [--no-allowed-signers]` | 自動設定 `gpg.format=ssh`、`gpg.ssh.program`、`user.signingkey`、`gpg.ssh.allowedSignersFile` |
| `se-ssh-key agent [--foreground] [--tcp-port <PORT>] [--stop]` | 管理本機簽章 Agent 與 Docker / Dev Container TCP Bridge（預設 port `19824`，搭配 `bin/se-ssh-key-remote`） |

---

## Dev Container、Docker-Wrapper 與 Covpages

- **Dev Container (`.devcontainer/`)**：在 Linux VS Code Dev Container 內開發並透過 `host.docker.internal:19824` 呼叫 **macOS 宿主 Apple Secure Enclave** 簽章（`key.se` 永不掛載、不轉發 `SSH_AUTH_SOCK`）。詳見 [.devcontainer/README.md](.devcontainer/README.md)。
- **Docker-Wrapper CLI (`bin/se-ssh-key-docker.sh`)**：提供 Docker/Podman 一鍵封裝（`build`、`shell`、`run`、`status`、`unlock`、`lock`、`covpages`），自動啟動本機驗證 Bridge 並設定 `/usr/local/bin/se-ssh-key-remote`。詳見 [docs/DOCKER.md](docs/DOCKER.md)。
- **Covpages 覆蓋率儀表板 (`docs/covpages/`)**：執行 `./scripts/generate-covpages.sh` 收集 Swift LLVM LCOV 覆蓋率並生成 GitHub Primer 靜態覆蓋率報告 [`docs/covpages/`](https://yongjhih.github.io/secure-enclave-ssh-key/covpages/)。

---

## 執行測試

測試套件涵蓋真實 Apple Secure Enclave 硬體簽章、`ssh-keygen -lf` / `ssh-keygen -Y verify` 交叉驗證、領域隔離（拒絕非 `SSHSIG` payload）、TTL 與 2FA 邏輯，以及端對端真實 `git commit -S` / `git verify-commit` / `git tag -s` / `git verify-tag`：

```bash
swift test
```
