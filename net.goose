// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Composable dotted L4 networking, poller, driver, SOCKS5, HTTP CONNECT, and PROXY v1/v2 (`import wing_base.net;`).
// For zero-TLS socket-only imports, import leaf modules (e.g. `wing_base.net.tcp`, `wing_base.net.udp`).
namespace wing_net;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import rfc.http;
import rfc.dns;
import rfc.h2;
import rfc.tls;
import http.headers;
import wing_dns;
import tls;
import tls.session_net_internal;
import tls.session_net;
import tls.backend_transport_internal;
import tls.backend_net_transport;
import quic;

import net.internal;
import net.wasm_loopback_internal;
import net.tunnel_internal;
import net.pool_internal;
import net.poller_internal;
import net.want_queue;
import net.slowloris;
import net.proxy;
import net.socks5;
import net.http_connect;
import net.tcp;
import net.udp;
import net.transport;
import net.pool;
import net.upstream_pool;
import net.happy_eyeballs;
import net.proxy_protocol_internal;
import net.proxy_protocol;
import net.retry;
import net.masque;
import net.isolation;
import net.sockopt;
import net.driver;
import net.accel;
import net.poller;
import net.event_loop;
import net.io_host_internal;
import net.io_host_loop_internal;
import net.io_host;
import net.dst_internal;
import net.dst;
import net.goose_io;
