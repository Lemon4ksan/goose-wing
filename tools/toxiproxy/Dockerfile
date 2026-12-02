# syntax=docker/dockerfile:1
FROM ubuntu:24.04 AS goose-builder

ENV DEBIAN_FRONTEND=noninteractive

RUN (apt-get update -o Acquire::Retries=2 -o Acquire::http::Timeout=15 -o APT::Update::Error-Mode=any \
    || (sed -i 's|archive.ubuntu.com|azure.archive.ubuntu.com|g; s|security.ubuntu.com|azure.archive.ubuntu.com|g' /etc/apt/sources.list.d/ubuntu.sources \
        && apt-get update -o Acquire::Retries=3 -o Acquire::http::Timeout=15 -o APT::Update::Error-Mode=any) \
    || (sed -i 's|azure.archive.ubuntu.com|mirrors.edge.kernel.org|g' /etc/apt/sources.list.d/ubuntu.sources \
        && apt-get update -o Acquire::Retries=3)) \
    && apt-get install -y --no-install-recommends \
    build-essential \
    cmake \
    ninja-build \
    git \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN git clone --depth 1 https://github.com/aardappel/goose.git /tmp/goose-src && \
    cmake -S /tmp/goose-src -B /tmp/goose-build -G Ninja -DCMAKE_BUILD_TYPE=Release && \
    cmake --build /tmp/goose-build --target goose --parallel && \
    mkdir -p /opt/goose && \
    cp /tmp/goose-build/goose /opt/goose/goose && \
    cp -R /tmp/goose-src/stdlib /opt/goose/stdlib && \
    if [ -d /tmp/goose-build/tcclib ]; then cp -R /tmp/goose-build/tcclib /opt/goose/tcclib; fi

FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

# 1. Install toolchains, Python 3, git, and curl
RUN (apt-get update -o Acquire::Retries=2 -o Acquire::http::Timeout=15 -o APT::Update::Error-Mode=any \
    || (sed -i 's|archive.ubuntu.com|azure.archive.ubuntu.com|g; s|security.ubuntu.com|azure.archive.ubuntu.com|g' /etc/apt/sources.list.d/ubuntu.sources \
        && apt-get update -o Acquire::Retries=3 -o Acquire::http::Timeout=15 -o APT::Update::Error-Mode=any) \
    || (sed -i 's|azure.archive.ubuntu.com|mirrors.edge.kernel.org|g' /etc/apt/sources.list.d/ubuntu.sources \
        && apt-get update -o Acquire::Retries=3)) \
    && apt-get install -y --no-install-recommends \
    build-essential \
    gcc \
    git \
    curl \
    ca-certificates \
    python3 \
    procps \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# 2. Install Goose compiler (master) with stdlib
COPY --from=goose-builder /opt/goose /opt/goose
RUN ln -s /opt/goose/goose /usr/local/bin/goose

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
