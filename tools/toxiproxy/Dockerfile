# syntax=docker/dockerfile:1
FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09

ENV DEBIAN_FRONTEND=noninteractive

# 1. Install toolchains, Python 3, git, and curl
RUN PKGS="build-essential gcc git curl ca-certificates python3 procps"; \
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

# 2. Install official Goose compiler (v2026.5)
RUN curl -fsSL --retry 5 --retry-delay 2 --retry-connrefused \
        -o /tmp/goose.tar.gz \
        https://github.com/aardappel/goose/releases/download/v2026.5/goose-v2026.5-linux-x64.tar.gz && \
    echo "2a35f7bc94b9c1d43c3afd1c411b72dfa40449a9ae5e1d24d9c89eb21a99f9f6  /tmp/goose.tar.gz" | sha256sum -c - && \
    tar -xzf /tmp/goose.tar.gz -C /opt && \
    rm -f /tmp/goose.tar.gz && \
    ln -sf /opt/goose-v2026.5-linux-x64/goose /usr/local/bin/goose

# 3. Download official Shopify Toxiproxy server & cli (v2.13.0)
RUN curl -sSL --retry 5 -o /usr/local/bin/toxiproxy-server https://github.com/Shopify/toxiproxy/releases/download/v2.13.0/toxiproxy-server-linux-amd64 && \
    chmod +x /usr/local/bin/toxiproxy-server && \
    curl -sSL --retry 5 -o /usr/local/bin/toxiproxy-cli https://github.com/Shopify/toxiproxy/releases/download/v2.13.0/toxiproxy-cli-linux-amd64 && \
    chmod +x /usr/local/bin/toxiproxy-cli

# 4. Copy repository sources
COPY . /app

# 5. Compile standalone goose_chaos_server and goose_chaos_client
RUN mkdir -p /app/tools/bin && \
    goose build tools/toxiproxy/goose_chaos_server.goose -o /app/tools/bin/goose_chaos_server -O2 && \
    goose build tools/toxiproxy/goose_chaos_client.goose -o /app/tools/bin/goose_chaos_client -O2 && \
    ln -s /usr/local/bin/toxiproxy-server /app/tools/bin/toxiproxy-server && \
    ln -s /usr/local/bin/toxiproxy-cli /app/tools/bin/toxiproxy-cli

# 6. Normalize line endings and permissions for entrypoint
RUN sed -i 's/\r$//' /app/tools/toxiproxy/entrypoint.sh && \
    chmod +x /app/tools/toxiproxy/entrypoint.sh

EXPOSE 8474 8080 8475-8500

ENTRYPOINT ["/app/tools/toxiproxy/entrypoint.sh"]
