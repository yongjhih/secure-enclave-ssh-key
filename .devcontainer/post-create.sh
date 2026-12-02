#!/usr/bin/env bash
set -euo pipefail

SE_SSH_DIR="${SE_SSH_KEY_HOME:-$HOME/.se-ssh-key}"

if [ -f "$SE_SSH_DIR/config.json" ] && [ -f "$SE_SSH_DIR/id_ecdsa.pub" ]; then
  KEY_ID="$(python3 -c "import json; print(json.load(open('$SE_SSH_DIR/config.json'))['keyID'])")"
  git config --global gpg.format ssh
  git config --global gpg.ssh.program /usr/local/bin/se-ssh-key-remote
  git config --global user.signingkey "$SE_SSH_DIR/id_ecdsa.pub"
  if [ -f "$SE_SSH_DIR/allowed_signers" ]; then
    git config --global gpg.ssh.allowedSignersFile "$SE_SSH_DIR/allowed_signers"
  fi
  git config --global commit.gpgsign true
  git config --global tag.gpgsign true
  echo "[se-ssh-key devcontainer] Configured git SSH signing via host Apple Secure Enclave (Key ID: $KEY_ID, no SSH_AUTH_SOCK)."
  echo "[se-ssh-key devcontainer] Ensure host agent bridge is running on macOS:"
  echo "  se-ssh-key agent --tcp-port 19824"
else
  echo "[se-ssh-key devcontainer] Note: ~/.se-ssh-key/config.json not mounted; run 'se-ssh-key init' on macOS host to enable container signing."
fi
