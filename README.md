# secure-enclave-ssh-key (`se-ssh-key`)

[English](README.md) | [繁體中文](README.zh-TW.md) | [Documentation (GitHub Pages)](https://yongjhih.github.io/secure-enclave-ssh-key/) | [Coverage Report (covpages)](https://yongjhih.github.io/secure-enclave-ssh-key/covpages/)

[![Coverage](https://yongjhih.github.io/secure-enclave-ssh-key/covpages/badge.svg)](https://yongjhih.github.io/secure-enclave-ssh-key/covpages/)
[![Devcontainer](https://img.shields.io/badge/devcontainer-ready-blue.svg)](.devcontainer/README.md)
[![Docker](https://img.shields.io/badge/docker--wrapper-ready-informational.svg)](docs/DOCKER.md)

**Hardware-backed, signing-only OpenSSH (ECDSA NIST P-256) key management & Git signing for macOS Secure Enclave — with a strict hardware-capped 5-minute auto-sign window, Touch ID / WebAuthn Passkey activation, and zero `SSH_AUTH_SOCK` exposure.**

- **Signing-Only Isolation (No `SSH_AUTH_SOCK`)**: Intentionally does **not** run an OpenSSH authentication agent. Designed for organizations that disable SSH Git clone/push (enforcing HTTPS + SSO/Token) while still requiring hardware-backed Git commit & tag verification. Even at the cryptographic level, the local signing daemon rejects any payload that does not start with the OpenSSH `SSHSIG` magic preamble.
- **Hardware-Bound Private Key**: Private key is generated inside Apple Secure Enclave and **cannot be exported**. Only the hardware-UID-encrypted opaque token blob is stored on disk (`~/.se-ssh-key/key.se`, `0600`).
- **100% Standard OpenSSH (`RFC 5656` + `PROTOCOL.sshsig`)**: Emits standard `ecdsa-sha2-nistp256` public keys, `allowed_signers` entries, and `-----BEGIN SSH SIGNATURE-----` blocks verified natively by `ssh-keygen -Y verify`, `git verify-commit`, `git verify-tag`, GitHub, and GitLab **Verified** badges.
- **Strict ≤ 5-Minute Auto-Sign Window**: Auto-signs commits seamlessly within the active window (capped at macOS `LATouchIDAuthenticationMaximumAllowableReuseDuration` = `300s`). Automatically invalidates on timeout or `se-ssh-key lock`.
- **Touch ID + WebAuthn/FIDO2 Passkey**: Supports macOS Touch ID / Apple Watch / system password **and** WebAuthn/FIDO2 Passkeys (iCloud Keychain, 1Password, Touch ID WebAuthn, YubiKey) with zero external dependencies and **no Apple Developer certificate required**.

---

## Why Signing-Only SSH Key?

Many teams want hardware-backed Git commit signing on macOS without:
1. Managing GnuPG (`gpg-agent`, `GPG_TTY`, keyrings, OpenPGP subkeys), **and**
2. Exposing an `SSH_AUTH_SOCK` agent that allows `ssh` / `git clone` authentication against internal repositories.

`se-ssh-key` plugs directly into Git's `gpg.ssh.program` (`ssh-keygen -Y sign`), keeping SSH transport authentication completely disabled while giving you the exact same Secure Enclave + Touch ID / Passkey + ≤ 5-minute unlock window workflow as [`secure-enclave-gpg`](https://github.com/yongjhih/secure-enclave-gpg).

---

## Architecture

```text
git commit -S / git tag -s  (transport stays HTTPS + SSO / Token)
   │  (-Y sign -n git -f ~/.se-ssh-key/id_ecdsa.pub <buffer>)
   ▼
se-ssh-key CLI ──(-Y verify / other key)──▶ system ssh-keygen (/usr/bin/ssh-keygen)
   │  (SSHSIG pre-sign payload over ~/.se-ssh-key/agent.sock, 0600 + UID check)
   │  (NO SSH_AUTH_SOCK exposed — ssh / git clone cannot see this key)
   ▼
se-ssh-key agent (enforces "SSHSIG" preamble + strict <= 300s hardware TTL)
   ├─ Active window? ──────────▶ Sign inside Apple Secure Enclave (ECDSA P-256)
   └─ Locked / Expired (>5m)? ─▶ Re-activate via Touch ID and/or WebAuthn Passkey
                                  └─ Cache LAContext <= 300s, auto-invalidate on expiry
   ▼
-----BEGIN SSH SIGNATURE----- ──▶ git commit ──▶ GitHub / GitLab Verified ✅
```

---

## Quick Start

### 1. Build & Install (macOS 13+, Apple Silicon / T2 with Secure Enclave)

```bash
git clone https://github.com/yongjhih/secure-enclave-ssh-key.git
cd secure-enclave-ssh-key
swift build -c release
mkdir -p ~/.local/bin
install -m 755 .build/release/se-ssh-key ~/.local/bin/se-ssh-key
```

Ensure `~/.local/bin` is in your `PATH`.

### 2. Initialize Your Secure Enclave SSH Signing Key & Configure Git

```bash
# Strict hardware .userPresence mode (default TTL: 300s = 5 min)
se-ssh-key init --setup-git

# Or hybrid mode (unlock with Touch ID OR standalone Passkey)
se-ssh-key init --auth-mode hybrid --setup-git
```

This writes:
- `~/.se-ssh-key/key.se` (`0600`) — opaque Secure Enclave hardware token
- `~/.se-ssh-key/id_ecdsa.pub` (`0644`) — standard OpenSSH public key
- `~/.se-ssh-key/allowed_signers` (`0644`) — ready for `git verify-commit` / `git log --show-signature`

And configures Git:
```ini
[gpg]
    format = ssh
[gpg "ssh"]
    program = /Users/<you>/.local/bin/se-ssh-key
    allowedSignersFile = /Users/<you>/.se-ssh-key/allowed_signers
[user]
    signingkey = /Users/<you>/.se-ssh-key/id_ecdsa.pub
[commit]
    gpgsign = true
[tag]
    gpgsign = true
```

### 3. Upload Public Key to GitHub / GitLab as a **Signing Key**

```bash
se-ssh-key export-public | gh ssh-key add --type signing -t "Mac Secure Enclave" -
```

Or paste `se-ssh-key export-public` into **GitHub → Settings → SSH and GPG keys → New SSH key → Key type: Signing Key** (or GitLab **Usage type: Signing**).

### 4. (Optional) Enforce HTTPS-Only Clone While Keeping SSH Signing

Add to `~/.gitconfig` to guarantee internal repos never fall back to SSH clone:

```ini
[url "https://github.com/"]
    insteadOf = git@github.com:
    insteadOf = ssh://git@github.com/
```

### 5. (Optional) Register a WebAuthn / FIDO2 Passkey

```bash
se-ssh-key passkey register --label "My Mac / YubiKey Passkey"
se-ssh-key config --prefer-auth passkey
```

### 6. Sign & Verify Commits, Tags, and Files

```bash
git commit -m "Signed by Apple Secure Enclave"
git verify-commit HEAD

git tag -s v0.1.0 -m "Release v0.1.0"
git verify-tag v0.1.0

# Standalone file signing & verification (compatible with `ssh-keygen -Y verify`)
se-ssh-key sign -n release artifact.tar.gz
se-ssh-key verify -n release -s artifact.tar.gz.sig artifact.tar.gz
```

---

### 7. Multiple Emails & Bot Accounts (Multi-Key + Alias Principals)

- **Separate GitHub account / Bot account** (GitHub forbids reusing the same SSH key across accounts): re-run `se-ssh-key init` with a new `--email` to create an independent Secure Enclave key alongside your primary key. All keys share the same `se-ssh-key agent`, auto-route by `-f`, and automatically merge into `~/.se-ssh-key/allowed_signers`:
  ```bash
  se-ssh-key init --email "364063943+repropertyx-bot@users.noreply.github.com" --name bot
  se-ssh-key export-public --email "364063943+repropertyx-bot@users.noreply.github.com"
  se-ssh-key setup-git --local --email "364063943+repropertyx-bot@users.noreply.github.com" --set-user-email
  ```
- **Multiple verified emails on the same GitHub account**: bind additional principal emails to your existing key so `git verify-commit` recognizes all of them:
  ```bash
  se-ssh-key add-email "work@company.com"
  ```

---

## CLI Reference

| Command | Description |
| :--- | :--- |
| `se-ssh-key init [options]` | Generate a Secure Enclave P-256 SSH signing key; re-run with a new `--email` to add a bot/work key (`--email`, `--name`, `--comment`, `--auth-mode touchid\|hybrid`, `--ttl 1..300`, `--setup-git`, `--global\|--local`, `--force`) |
| `se-ssh-key list` | List all managed Secure Enclave SSH signing keys (primary + additional) |
| `se-ssh-key status` | Show key ID, SHA-256 fingerprint, agent state, extra keys, auth mode, Passkey status, and remaining unlock seconds |
| `se-ssh-key unlock [--touchid\|--passkey]` | Manually activate the signing window (max 300s) |
| `se-ssh-key lock` | Immediately lock and invalidate the active `LAContext` / session |
| `se-ssh-key export-public [--email ...\|--key ...]` | Print OpenSSH public key line (`ecdsa-sha2-nistp256 ...`) |
| `se-ssh-key export-allowed-signers` | Print combined OpenSSH `allowed_signers` for all managed keys |
| `se-ssh-key add-email <email> [--key ...]` | Add an alias principal email to an existing key and update `allowed_signers` |
| `se-ssh-key remove (--email ...\|--key ...)` | Remove an additional managed key |
| `se-ssh-key sign [--email ...\|--key ...] [-n <ns>] [--hash sha512\|sha256] [<file>]` | Sign a file (`<file>.sig`) or stdin (`SSHSIG` to stdout) |
| `se-ssh-key verify -s <sigfile> [-n <ns>] [--email ...\|--key ...] [<file>]` | Verify an `SSHSIG` signature natively using CryptoKit |
| `se-ssh-key passkey register [--label ...]` | Register a WebAuthn/FIDO2 Passkey via ephemeral `http://localhost:<port>` |
| `se-ssh-key passkey auth` | Verify registered Passkey interactively |
| `se-ssh-key passkey remove` | Remove registered Passkey |
| `se-ssh-key config [--ttl 1..300] [--prefer-auth touchid\|passkey]` | Update runtime TTL cap and default re-activation method |
| `se-ssh-key setup-git [--global\|--local] [--email ...\|--key ...] [--set-user-email] [--no-allowed-signers]` | Configure `gpg.format=ssh`, `gpg.ssh.program`, `user.signingkey`, `gpg.ssh.allowedSignersFile` |
| `se-ssh-key agent [--foreground] [--tcp-port <PORT>] [--stop]` | Manage local signing agent & authenticated localhost TCP bridge (default port `19824`) for Docker / Dev Containers (`bin/se-ssh-key-remote`) |

---

## Dev Container, Docker-Wrapper & Covpages

- **Dev Container (`.devcontainer/`)**: Develop inside a Linux VS Code Dev Container while signing Git commits using your **macOS host's Apple Secure Enclave** over `host.docker.internal:19824` (`key.se` is never mounted and `SSH_AUTH_SOCK` is never forwarded). See [.devcontainer/README.md](.devcontainer/README.md).
- **Docker-Wrapper CLI (`bin/se-ssh-key-docker.sh`)**: Zero-setup wrapper for Docker/Podman (`build`, `shell`, `run`, `status`, `unlock`, `lock`, `covpages`) that auto-starts the authenticated host bridge and configures `/usr/local/bin/se-ssh-key-remote`. See [docs/DOCKER.md](docs/DOCKER.md).
- **Covpages Coverage Dashboard (`docs/covpages/`)**: Run `./scripts/generate-covpages.sh` to collect Swift LLVM LCOV coverage and build the GitHub Primer coverage dashboard at [`docs/covpages/`](https://yongjhih.github.io/secure-enclave-ssh-key/covpages/).

---

## Comparison

| Approach | Private Key in Secure Enclave | Exposes `SSH_AUTH_SOCK` (SSH Clone/Login) | Auto-Sign Window (≤ 5m) | Passkey / WebAuthn Activation | Requires GnuPG |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`se-ssh-key`** | **Yes (NIST P-256)** | **No (Signing-Only + `SSHSIG` guard)** | **Yes (hard cap 300s)** | **Yes (Built-in ES256 verifier)** | **No** |
| [`se-gpg`](https://github.com/yongjhih/secure-enclave-gpg) | Yes (NIST P-256) | No (OpenPGP) | Yes (hard cap 300s) | Yes | Optional (`gpg --verify`) |
| `Secretive` | Yes (NIST P-256) | Yes (`socket.ssh`) | No (always prompt or never) | No | No |
| YubiKey (`ed25519-sk`) | External Hardware | Optional | No (touch per sign) | No | No |

---

## Security Notes & Testing

- **No Apple Developer certificate required**: Uses Swift `CryptoKit.SecureEnclave.P256.Signing.PrivateKey.dataRepresentation` directly, avoiding `errSecMissingEntitlement (-34018)`.
- **Cryptographic Domain Separation**: `AgentSession.sign` refuses any payload that does not start with the 6-byte `"SSHSIG"` preamble, ensuring the key can never sign an SSH login/clone userauth challenge.
- **Socket & File Permissions**: `~/.se-ssh-key` (`0700`), `config.json` / `key.se` / `agent.sock` / `bridge.token` (`0600`), plus `getpeereid()` UID enforcement on every local IPC connection and constant-time bearer token verification on the optional localhost TCP bridge.

Run the full test suite (real Secure Enclave + `ssh-keygen -lf` + `ssh-keygen -Y verify` + end-to-end `git commit -S` / `git verify-commit` / `git tag -s` / `git verify-tag`):

```bash
swift test
```
