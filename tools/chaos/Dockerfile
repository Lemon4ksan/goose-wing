# syntax=docker/dockerfile:1
FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09

ENV DEBIAN_FRONTEND=noninteractive

# 1. Install toolchains, Python 3, and curl
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    gcc \
    curl \
    ca-certificates \
    python3 \
    procps \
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

# 3. Copy repository tree
COPY . /app

# 4. Compile native Chaos Reactor server with Goose & GCC -O2
RUN mkdir -p /app/tools/bin && \
    goose build tools/chaos/server.goose -o /app/tools/bin/chaos_server -O2

# 5. Normalize line endings and permissions for entrypoint
RUN sed -i 's/\r$//' /app/tools/chaos/entrypoint.sh && \
    chmod +x /app/tools/chaos/entrypoint.sh

EXPOSE 8088

ENTRYPOINT ["/app/tools/chaos/entrypoint.sh"]
