# syntax=docker/dockerfile:1
FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09

ENV DEBIAN_FRONTEND=noninteractive

RUN set -eux; \
    cp /etc/apt/sources.list.d/ubuntu.sources /tmp/ubuntu.sources.orig; \
    apt_opts="-o Acquire::Retries=5 -o Acquire::http::Timeout=20 -o Acquire::ForceIPv4=true"; \
    ok=0; \
    for mirror in "" "http://azure.archive.ubuntu.com/ubuntu" "http://mirrors.edge.kernel.org/ubuntu"; do \
        cp /tmp/ubuntu.sources.orig /etc/apt/sources.list.d/ubuntu.sources; \
        if [ -n "$mirror" ]; then \
            sed -i -E "s|https?://(archive|security)\.ubuntu\.com/ubuntu|$mirror|g" /etc/apt/sources.list.d/ubuntu.sources; \
        fi; \
        if apt-get $apt_opts update && apt-get $apt_opts install -y --no-install-recommends \
            build-essential \
            cmake \
            g++ \
            gcc \
            curl \
            git \
            golang-go \
            ca-certificates \
            openssl \
            libssl3t64 \
            python3; then \
            ok=1; \
            break; \
        fi; \
        rm -rf /var/lib/apt/lists/*; \
    done; \
    rm -f /tmp/ubuntu.sources.orig; \
    rm -rf /var/lib/apt/lists/*; \
    [ "$ok" -eq 1 ]

WORKDIR /app

RUN curl -fsSL --retry 5 --retry-delay 2 --retry-connrefused \
        -o /tmp/goose.tar.gz \
        https://github.com/aardappel/goose/releases/download/v2026.8/goose-v2026.8-linux-x64.tar.gz && \
    echo "2a35f7bc94b9c1d43c3afd1c411b72dfa40449a9ae5e1d24d9c89eb21a99f9f6  /tmp/goose.tar.gz" | sha256sum -c - && \
    tar -xzf /tmp/goose.tar.gz -C /opt && \
    rm -f /tmp/goose.tar.gz && \
    ln -sf /opt/goose-v2026.8-linux-x64/goose /usr/local/bin/goose

RUN git clone --depth 1 https://boringssl.googlesource.com/boringssl /opt/boringssl && \
    cd /opt/boringssl/ssl/test/runner && \
    go test -c -o /opt/bogo_runner .

COPY . /app

RUN mkdir -p /app/tools/bin && \
    goose build -O2 -o /app/tools/bin/bogo_shim tools/bogo/shim.goose

ENTRYPOINT ["/opt/bogo_runner"]
CMD [ \
    "-shim-path", "/app/tools/bin/bogo_shim", \
    "-shim-config", "/app/tools/bogo/bogo_config.json", \
    "-allow-unimplemented", \
    "-test", "Basic-Client-TLS13;Basic-Server-TLS13;TLS13-*;*-TLS13*" \
]
