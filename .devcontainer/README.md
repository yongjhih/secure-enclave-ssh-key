# secure-enclave-ssh-key Dev Container

This directory provides a [Development Container](https://containers.dev/) configuration that lets you develop inside a Linux container (VS Code Dev Containers / Docker Desktop on macOS) while signing `git commit` and `git tag -s` using your **macOS host's Apple Secure Enclave + Touch ID / Passkey** — with zero `SSH_AUTH_SOCK` exposure.

## Security Boundary

- **Private key never enters the container**: `~/.se-ssh-key/key.se` is intentionally **not** mounted.
- **No SSH authentication forwarding**: Neither `SSH_AUTH_SOCK` nor any SSH clone credential is exposed to the container. The host daemon strictly enforces the `SSHSIG` preamble.
- Only read-only public metadata (`config.json`, `id_ecdsa.pub`, `allowed_signers`) and a 32-byte bearer token (`bridge.token`) are mounted.
- Signing requests travel over `host.docker.internal:19824` to your macOS host `se-ssh-key agent` (bound strictly to `127.0.0.1:19824`), which enforces the ≤ 5-minute window and prompts Touch ID / WebAuthn Passkey on macOS when expired.

## Quick Start

1. On your macOS host, make sure `se-ssh-key` is initialized and start the authenticated localhost TCP bridge:
   ```bash
   se-ssh-key init --setup-git
   se-ssh-key agent --stop || true
   se-ssh-key agent --tcp-port 19824
   ```
2. Open this repository in VS Code and run **Dev Containers: Reopen in Container**.
3. Inside the container terminal, verify bridge connectivity and commit as usual:
   ```bash
   se-ssh-key-remote status
   git commit -m "Signed from Linux Dev Container via Mac Secure Enclave"
   git verify-commit HEAD
   ```
