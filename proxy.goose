// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Composable dotted reverse proxy, load balancer, and H2 upstream entrypoint (`import wing_base.proxy;`).
namespace wing_proxy;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import rfc.http;
import rfc.h2;
import rfc.tls;
import rfc.dns;
import rfc.huffman;
import http;
import http2;
import net;
import tls;
import tls.stream;
import tls.client_handshake;
import tls.server_handshake;
import net.transport;
import net.pool;
import security;
import wire;

import proxy.internal;
import proxy.headers_internal;
import proxy.health_check;
import proxy.load_balancer;
import proxy.reverse_proxy;
import proxy.stream_relay;
import proxy.h2_upstream;
