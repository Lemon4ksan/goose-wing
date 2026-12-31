# syntax=docker/dockerfile:1
FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09

ENV DEBIAN_FRONTEND=noninteractive

# 1. Install toolchains, OpenSSL (CLI + shared libs), Python 3, git, and curl
RUN PKGS="build-essential gcc git curl ca-certificates openssl libssl3t64 python3 procps"; \
    (apt-get update -o Acquire::Retries=2 -o Acquire::http::Timeout=15 -o APT::Update::Error-Mode=any \
        && apt-get install -y --no-install-recommends $PKGS) \
    || (sed -i 's|archive.ubuntu.com|azure.archive.ubuntu.com|g; s|security.ubuntu.com|azure.archive.ubuntu.com|g' /etc/apt/sources.list.d/ubuntu.sources \
        && apt-get update -o Acquire::Retries=3 -o Acquire::http::Timeout=15 -o APT::Update::Error-Mode=any \
        && apt-get install -y --no-install-recommends $PKGS) \
    || (sed -i 's|azure.archive.ubuntu.com|mirrors.edge.kernel.org|g' /etc/apt/sources.list.d/ubuntu.sources \
        && apt-get update -o Acquire::Retries=3 \
        && apt-get install -y --no-install-recommends $PKGS) \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# 2. Install official Goose compiler (v2026.8)
RUN curl -fsSL --retry 5 --retry-delay 2 --retry-connrefused \
        -o /tmp/goose.tar.gz \
        https://github.com/aardappel/goose/releases/download/v2026.8/goose-v2026.8-linux-x64.tar.gz && \
    echo "2a35f7bc94b9c1d43c3afd1c411b72dfa40449a9ae5e1d24d9c89eb21a99f9f6  /tmp/goose.tar.gz" | sha256sum -c - && \
    tar -xzf /tmp/goose.tar.gz -C /opt && \
    rm -f /tmp/goose.tar.gz && \
    ln -sf /opt/goose-v2026.8-linux-x64/goose /usr/local/bin/goose

# 3. Copy repository tree
COPY . /app

# 4. Compile native TLS 1.3 server and client with Goose & GCC -O2
RUN mkdir -p /app/tools/bin && \
    goose build tools/tls/server.goose -o /app/tools/bin/tls_server -O2 && \
    goose build tools/tls/client.goose -o /app/tools/bin/tls_client -O2

# 5. Normalize line endings and permissions for entrypoint
RUN sed -i 's/\r$//' /app/tools/tls/entrypoint.sh && \
    chmod +x /app/tools/tls/entrypoint.sh

EXPOSE 8443

ENTRYPOINT ["/app/tools/tls/entrypoint.sh"]
