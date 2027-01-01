# syntax=docker/dockerfile:1
FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    gcc \
    curl \
    git \
    ca-certificates \
    openssl \
    libssl3t64 \
    python3 \
    python3-pip \
    python3-venv \
    bsdmainutils \
    dnsutils \
    procps \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

RUN curl -fsSL --retry 5 --retry-delay 2 --retry-connrefused \
        -o /tmp/goose.tar.gz \
        https://github.com/aardappel/goose/releases/download/v2026.8/goose-v2026.8-linux-x64.tar.gz && \
    echo "6c80b17f02a2c9ce77cd67b611f5c4963c56cd6a2cf59100b3b21342faf299a2  /tmp/goose.tar.gz" | sha256sum -c - && \
    tar -xzf /tmp/goose.tar.gz -C /opt && \
    rm -f /tmp/goose.tar.gz && \
    ln -sf /opt/goose-v2026.8-linux-x64/goose /usr/local/bin/goose

RUN python3 -m venv /opt/audit-venv && \
    printf '%s\n' \
        'tlslite-ng==0.8.2 --hash=sha256:bc17945ab48c7a2ecb16ae9d4b32cf976bfd67d7db74c0fedc093f9094e49ae5 --hash=sha256:9ac377526c60a7d6e7625bd49e7a5ae551b12b0465b07d691342c64a0b3e8440' \
        'ecdsa==0.19.2 --hash=sha256:840f5dc5e375c68f36c1a7a5b9caad28f95daa65185c9253c0c08dd952bb7399 --hash=sha256:62635b0ac1ca2e027f82122b5b81cb706edc38cd91c63dda28e4f3455a2bf930' \
        'six==1.17.0 --hash=sha256:4721f391ed90541fddacab5acf947aa0d3dc7d27b2e1e8eda2be8970586c3274 --hash=sha256:ff70335d468e7eb6ec65b95b99d3a2836546063f63acc5171de367e834932a81' \
        > /tmp/audit-reqs.txt && \
    /opt/audit-venv/bin/pip install --no-cache-dir --require-hashes -r /tmp/audit-reqs.txt && \
    rm -f /tmp/audit-reqs.txt && \
    git clone --depth 1 https://github.com/tlsfuzzer/tlsfuzzer.git /opt/tlsfuzzer

COPY . /app

RUN mkdir -p /app/tools/bin && \
    goose build -O2 -o /app/tools/bin/tls_server tools/tls/server.goose

EXPOSE 8443

ENTRYPOINT ["/app/tools/bin/tls_server"]
