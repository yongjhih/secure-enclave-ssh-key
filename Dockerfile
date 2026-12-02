# Lightweight container image for secure-enclave-ssh-key remote signing & covpages
FROM node:22-bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    openssh-client \
    python3 \
    ca-certificates \
    curl \
    bash \
    && rm -rf /var/lib/apt/lists/*

COPY bin/se-ssh-key-remote /usr/local/bin/se-ssh-key-remote
RUN chmod +x /usr/local/bin/se-ssh-key-remote

ENV SE_SSH_KEY_AGENT_HOST=host.docker.internal
ENV SE_SSH_KEY_AGENT_PORT=19824
ENV SE_SSH_KEY_HOME=/home/node/.se-ssh-key

WORKDIR /workspace
ENTRYPOINT ["/usr/local/bin/se-ssh-key-remote"]
CMD ["--help"]
