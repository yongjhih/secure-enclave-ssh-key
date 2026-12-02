FROM mcr.microsoft.com/devcontainers/base:bookworm

RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    openssh-client \
    python3 \
    curl \
    ca-certificates \
    nodejs \
    npm \
    && rm -rf /var/lib/apt/lists/*

COPY bin/se-ssh-key-remote /usr/local/bin/se-ssh-key-remote
RUN chmod +x /usr/local/bin/se-ssh-key-remote
