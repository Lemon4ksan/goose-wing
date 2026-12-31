# syntax=docker/dockerfile:1
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Lemon4ksan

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
            clang \
            cmake \
            gcc \
            g++ \
            git \
            valgrind \
            binutils \
            curl \
            ca-certificates \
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

COPY . /app

RUN mkdir -p /app/.lit/cache/ctgrind && \
    goose --standalone --header /app/.lit/cache/ctgrind/ctgrind_target.h \
        -o /app/.lit/cache/ctgrind/ctgrind_target.c tools/ctgrind/ctgrind_target.goose && \
    gcc -O2 -g -DUSE_VALGRIND=1 -DWING_CTGRIND_VALGRIND=1 -fno-store-merging -mstackrealign -Wall -Wextra -Werror \
        -c tools/ctgrind/ctgrind_harness.c -o /app/.lit/cache/ctgrind/ctgrind_harness.gcc.o && \
    gcc -O2 -g -fno-store-merging -mstackrealign \
        -c /app/.lit/cache/ctgrind/ctgrind_target.c -o /app/.lit/cache/ctgrind/ctgrind_target.gcc.o && \
    gcc -O2 -g -fno-store-merging -mstackrealign \
        /app/.lit/cache/ctgrind/ctgrind_target.gcc.o /app/.lit/cache/ctgrind/ctgrind_harness.gcc.o \
        shim/rio.c shim/uring.c shim/kqueue.c shim/core_base.c shim/simd.c \
        shim/tcp.c shim/tls_lock.c shim/af_xdp.c shim/dpdk.c shim/smartnic.c \
        shim/page_ring.c shim/page_mem.c shim/spsc.c shim/tls_backend.c \
        -lpthread -lm -ldl -o /app/.lit/cache/ctgrind/ctgrind_harness_gcc && \
    clang -O2 -g -DUSE_VALGRIND=1 -DWING_CTGRIND_VALGRIND=1 -Wall -Wextra -Werror \
        -c tools/ctgrind/ctgrind_harness.c -o /app/.lit/cache/ctgrind/ctgrind_harness.clang.o && \
    clang -O2 -g \
        -c /app/.lit/cache/ctgrind/ctgrind_target.c -o /app/.lit/cache/ctgrind/ctgrind_target.clang.o && \
    clang -O2 -g \
        /app/.lit/cache/ctgrind/ctgrind_target.clang.o /app/.lit/cache/ctgrind/ctgrind_harness.clang.o \
        shim/rio.c shim/uring.c shim/kqueue.c shim/core_base.c shim/simd.c \
        shim/tcp.c shim/tls_lock.c shim/af_xdp.c shim/dpdk.c shim/smartnic.c \
        shim/page_ring.c shim/page_mem.c shim/spsc.c shim/tls_backend.c \
        -lpthread -lm -ldl -o /app/.lit/cache/ctgrind/ctgrind_harness_clang

ENTRYPOINT ["sh", "-c", "valgrind --error-exitcode=42 --track-origins=yes /app/.lit/cache/ctgrind/ctgrind_harness_gcc && valgrind --error-exitcode=42 --track-origins=yes /app/.lit/cache/ctgrind/ctgrind_harness_clang"]
