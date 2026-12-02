#!/usr/bin/env bash
# ==============================================================================
# se-ssh-key-docker: Docker/Podman wrapper CLI for secure-enclave-ssh-key
#
# Enables Linux containers to sign Git commits & tags using the macOS host's
# Apple Secure Enclave (ECDSA P-256 SSHSIG) + Touch ID / WebAuthn Passkey via an
# authenticated localhost TCP bridge, without ever mounting the private key
# blob (`key.se`) or exposing SSH_AUTH_SOCK into the container.
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

SE_SSH_IMAGE="${SE_SSH_IMAGE:-se-ssh-key-docker:latest}"
SE_SSH_HOME_HOST="${SE_SSH_KEY_HOME:-$HOME/.se-ssh-key}"
SE_SSH_TCP_PORT="${SE_SSH_KEY_TCP_PORT:-19824}"
SE_SSH_BIN="${SE_SSH_KEY_BIN:-$(command -v se-ssh-key 2>/dev/null || echo "$HOME/.local/bin/se-ssh-key")}"

CONTAINER_RUNTIME=""
if [ "${SE_SSH_KEY_NO_DOCKER:-0}" != "1" ]; then
  if command -v docker >/dev/null 2>&1; then
    CONTAINER_RUNTIME="docker"
  elif command -v podman >/dev/null 2>&1; then
    CONTAINER_RUNTIME="podman"
  fi
fi

if [ -z "$CONTAINER_RUNTIME" ]; then
  echo "Error: Neither 'docker' nor 'podman' was found in your PATH." >&2
  echo "Install Docker (https://docs.docker.com/get-docker/) or Podman (https://podman.io/)." >&2
  exit 1
fi

usage() {
  cat <<EOF
se-ssh-key-docker — Docker/Podman wrapper for Apple Secure Enclave SSH signing

USAGE:
  se-ssh-key-docker <command> [args...]

COMMANDS:
  build                 Build local Docker image ($SE_SSH_IMAGE)
  shell                 Start an interactive container shell with Secure Enclave Git SSH signing ready
  run <cmd...>          Execute a command inside the container with Secure Enclave Git SSH signing ready
  status                Check macOS host se-ssh-key bridge status from inside the container
  unlock [--passkey]    Trigger host Touch ID / Passkey unlock from inside the container
  lock                  Lock the host se-ssh-key session from inside the container
  covpages [args...]    Run covpages report generation inside the container
  help, --help          Show this help message

ENVIRONMENT VARIABLES:
  SE_SSH_IMAGE          Container image (default: se-ssh-key-docker:latest)
  SE_SSH_KEY_TCP_PORT   Host localhost TCP bridge port (default: 19824)
  SE_SSH_KEY_HOME       Host se-ssh-key directory (default: ~/.se-ssh-key)
EOF
}

if [ $# -eq 0 ] || [ "$1" = "help" ] || [ "$1" = "--help" ] || [ "$1" = "-h" ]; then
  usage
  exit 0
fi

if [ "$1" = "build" ]; then
  shift
  echo "Building $SE_SSH_IMAGE from $REPO_ROOT/Dockerfile ..."
  exec "$CONTAINER_RUNTIME" build -t "$SE_SSH_IMAGE" "$@" "$REPO_ROOT"
fi

ensure_host_bridge() {
  if [ ! -f "$SE_SSH_HOME_HOST/config.json" ]; then
    echo "Error: se-ssh-key is not initialized in $SE_SSH_HOME_HOST. Run 'se-ssh-key init' on macOS first." >&2
    exit 1
  fi

  local need_start=1
  if [ -f "$SE_SSH_HOME_HOST/bridge.port" ]; then
    local running_port
    running_port="$(cat "$SE_SSH_HOME_HOST/bridge.port" 2>/dev/null || true)"
    if [ "$running_port" = "$SE_SSH_TCP_PORT" ] && [ -x "$SE_SSH_BIN" ] && "$SE_SSH_BIN" status >/dev/null 2>&1; then
      need_start=0
    fi
  fi

  if [ "$need_start" -eq 1 ]; then
    if [ ! -x "$SE_SSH_BIN" ]; then
      echo "Error: host se-ssh-key binary not found at $SE_SSH_BIN." >&2
      exit 1
    fi
    "$SE_SSH_BIN" agent --stop >/dev/null 2>&1 || true
    nohup "$SE_SSH_BIN" agent --foreground --tcp-port "$SE_SSH_TCP_PORT" \
      >>"$SE_SSH_HOME_HOST/agent.log" 2>&1 &
    for _ in $(seq 1 30); do
      if [ -f "$SE_SSH_HOME_HOST/bridge.port" ] && [ -f "$SE_SSH_HOME_HOST/bridge.token" ]; then
        break
      fi
      sleep 0.1
    done
  fi
}

TTY_FLAGS=("-i")
if [ -t 0 ] && [ -t 1 ]; then
  TTY_FLAGS=("-it")
fi

USER_FLAGS=()
if [ "$(uname -s)" != "MINGW"* ] && [ "$(uname -s)" != "CYGWIN"* ] && [ "$(id -u)" != "0" ]; then
  USER_FLAGS=("-u" "$(id -u):$(id -g)")
fi

build_common_args() {
  ensure_host_bridge
  local token
  token="$(cat "$SE_SSH_HOME_HOST/bridge.token")"
  COMMON_ARGS=(
    --rm
    "${TTY_FLAGS[@]}"
    --add-host=host.docker.internal:host-gateway
    -e "SE_SSH_KEY_AGENT_HOST=host.docker.internal"
    -e "SE_SSH_KEY_AGENT_PORT=$SE_SSH_TCP_PORT"
    -e "SE_SSH_KEY_BRIDGE_TOKEN=$token"
    -e "SE_SSH_KEY_HOME=/run/se-ssh-key"
    -v "$PWD:/workspace"
    -w /workspace
    -v "$SE_SSH_HOME_HOST/config.json:/run/se-ssh-key/config.json:ro"
    -v "$SE_SSH_HOME_HOST/id_ecdsa.pub:/run/se-ssh-key/id_ecdsa.pub:ro"
    -v "$SE_SSH_HOME_HOST/allowed_signers:/run/se-ssh-key/allowed_signers:ro"
  )
  # Notice: key.se is intentionally NEVER mounted and SSH_AUTH_SOCK is NEVER forwarded!
}

CMD="$1"
shift

case "$CMD" in
  status|unlock|lock)
    build_common_args
    exec "$CONTAINER_RUNTIME" run "${COMMON_ARGS[@]}" "$SE_SSH_IMAGE" "$CMD" "$@"
    ;;
  shell)
    build_common_args
    exec "$CONTAINER_RUNTIME" run "${COMMON_ARGS[@]}" \
      --entrypoint /bin/bash "$SE_SSH_IMAGE" -lc "
        git config --global gpg.format ssh
        git config --global gpg.ssh.program /usr/local/bin/se-ssh-key-remote
        git config --global user.signingkey /run/se-ssh-key/id_ecdsa.pub
        git config --global gpg.ssh.allowedSignersFile /run/se-ssh-key/allowed_signers
        git config --global commit.gpgsign true
        git config --global tag.gpgsign true
        exec bash
      "
    ;;
  run)
    if [ $# -eq 0 ]; then
      echo "Usage: se-ssh-key-docker run <command...>" >&2
      exit 2
    fi
    build_common_args
    exec "$CONTAINER_RUNTIME" run "${COMMON_ARGS[@]}" "${USER_FLAGS[@]}" \
      -e "HOME=/tmp/se-ssh-key-container-home" \
      --entrypoint /bin/bash "$SE_SSH_IMAGE" -lc "
        mkdir -p \"\$HOME\"
        git config --global --add safe.directory /workspace
        git config --global gpg.format ssh
        git config --global gpg.ssh.program /usr/local/bin/se-ssh-key-remote
        git config --global user.signingkey /run/se-ssh-key/id_ecdsa.pub
        git config --global gpg.ssh.allowedSignersFile /run/se-ssh-key/allowed_signers
        git config --global commit.gpgsign true
        git config --global tag.gpgsign true
        exec \"\$@\"
      " -- "$@"
    ;;
  covpages)
    COVPAGES_IMAGE="${COVPAGES_IMAGE:-ghcr.io/yongjhih/covpages:latest}"
    exec "$CONTAINER_RUNTIME" run --rm "${TTY_FLAGS[@]}" "${USER_FLAGS[@]}" \
      -v "$PWD:/workspace" -w /workspace \
      "$COVPAGES_IMAGE" "$@"
    ;;
  *)
    build_common_args
    exec "$CONTAINER_RUNTIME" run "${COMMON_ARGS[@]}" "$SE_SSH_IMAGE" "$CMD" "$@"
    ;;
esac
