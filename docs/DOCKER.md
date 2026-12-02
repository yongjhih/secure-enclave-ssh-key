# Dev Container, Docker-Wrapper & Covpages Guide

`secure-enclave-ssh-key` provides first-class support for:

1. **Dev Containers (`.devcontainer/`)**: Sign Git commits inside Linux VS Code Dev Containers via your macOS host's Apple Secure Enclave — without exposing `SSH_AUTH_SOCK`.
2. **Docker-Wrapper CLI (`bin/se-ssh-key-docker.sh`)**: Run commands or an interactive Linux shell inside Docker/Podman with automatic Secure Enclave host-bridge orchestration.
3. **Covpages (`scripts/generate-covpages.sh`)**: Collect real Swift LLVM LCOV coverage and publish a GitHub Primer coverage dashboard at `docs/covpages/`.

---

## 1. How Container-to-Mac Secure Enclave SSH Signing Works

Linux containers cannot access Apple's Secure Enclave directly. Instead of copying any private key or forwarding `SSH_AUTH_SOCK` into Docker:

1. The macOS host runs `se-ssh-key agent --tcp-port 19824`, bound strictly to `127.0.0.1:19824` and protected by a 32-byte random bearer token (`~/.se-ssh-key/bridge.token`, mode `0600`).
2. Inside the container, `/usr/local/bin/se-ssh-key-remote` acts as Git's `gpg.ssh.program`.
3. `key.se` is **never mounted** into the container, and `SSH_AUTH_SOCK` is **never forwarded**. When you run `git commit` inside Docker, `se-ssh-key-remote` sends only the OpenSSH `SSHSIG` pre-sign payload over `host.docker.internal:19824` with the bearer token.
4. Your macOS host verifies the `"SSHSIG"` preamble, signs inside Apple Secure Enclave (using the active ≤ 5m window, or triggering Touch ID / Passkey on macOS if expired), and returns the 64-byte ECDSA P-256 signature.
5. `se-ssh-key-remote` assembles the standard `-----BEGIN SSH SIGNATURE-----` block and delegates `-Y verify` to Linux `ssh-keygen`.

---

## 2. Docker-Wrapper CLI (`bin/se-ssh-key-docker.sh`)

```bash
# Build local image (se-ssh-key-docker:latest)
./bin/se-ssh-key-docker.sh build

# Check host Secure Enclave bridge status from inside Docker
./bin/se-ssh-key-docker.sh status

# Start an interactive Linux shell with Secure Enclave git SSH signing preconfigured
./bin/se-ssh-key-docker.sh shell

# Run a one-off git commit or verification inside Docker
./bin/se-ssh-key-docker.sh run git verify-commit HEAD

# Generate covpages report inside Docker
./bin/se-ssh-key-docker.sh covpages generate --input coverage/lcov.info --output docs/covpages
```

---

## 3. Dev Container (`.devcontainer/`)

1. On macOS host, start the localhost bridge:
   ```bash
   se-ssh-key agent --stop || true
   se-ssh-key agent --tcp-port 19824
   ```
2. Open the repo in VS Code → **Dev Containers: Reopen in Container**.
3. `.devcontainer/post-create.sh` configures `gpg.format = ssh`, `gpg.ssh.program = /usr/local/bin/se-ssh-key-remote`, `user.signingkey`, and `gpg.ssh.allowedSignersFile` automatically.

---

## 4. Covpages Coverage Dashboard (`docs/covpages/`)

Generate Swift LLVM LCOV coverage and build the static GitHub Pages coverage dashboard:

```bash
./scripts/generate-covpages.sh
```

The report is published at `https://yongjhih.github.io/secure-enclave-ssh-key/covpages/` with an SVG badge at `docs/covpages/badge.svg`.
