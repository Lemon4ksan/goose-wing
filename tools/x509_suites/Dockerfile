# syntax=docker/dockerfile:1
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Lemon4ksan

FROM golang:1.23-bookworm@sha256:167053a2bb901972bf2c1611f8f52c44d5fe7e762e5cab213708d82c421614db AS bettertls-builder
RUN go install github.com/Netflix/bettertls/test-suites/cmd/bettertls@v0.0.0-20260117180001-bc5adea19ed8

FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    gcc \
    curl \
    ca-certificates \
    openssl \
    python3 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

RUN curl -fsSL --retry 5 --retry-delay 2 --retry-connrefused \
        -o /tmp/goose.tar.gz \
        https://github.com/aardappel/goose/releases/download/v2026.8/goose-v2026.8-linux-x64.tar.gz && \
    echo "6c80b17f02a2c9ce77cd67b611f5c4963c56cd6a2cf59100b3b21342faf299a2  /tmp/goose.tar.gz" | sha256sum -c - && \
    tar -xzf /tmp/goose.tar.gz -C /opt && \
    rm -f /tmp/goose.tar.gz && \
    ln -sf /opt/goose-v2026.8-linux-x64/goose /usr/local/bin/goose

COPY --from=bettertls-builder /go/bin/bettertls /usr/local/bin/bettertls
COPY . /app

RUN mkdir -p /app/tools/bin && \
    goose build -O2 -o /app/tools/bin/x509_harness tools/x509_suites/x509_harness.goose

ENTRYPOINT ["python3", "/app/tools/x509_suites/runner.py"]
