# syntax=docker/dockerfile:1
FROM ubuntu:24.04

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

RUN git clone --depth 1 https://github.com/aardappel/goose.git /opt/goose && \
    cmake -S /opt/goose -B /opt/goose/build -DCMAKE_BUILD_TYPE=Release && \
    cmake --build /opt/goose/build -j 1 && \
    ln -s /opt/goose/build/goose /usr/local/bin/goose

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
