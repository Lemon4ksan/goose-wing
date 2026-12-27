// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Composable dotted Sans-IO wire framing subsystem entrypoint (`import wing_base.wire;`).
// Includes H1 request-line/response framing (`parse_http1_request_line`), H2 framing, HPACK,
// RAM budgets, `WirePipeline`, and `LayeredService` without pulling `server.*`, `net.*`, or `quic.*`.
// For H3 or socket-coupled exchange drivers, also import `wing_base.wire.h3` or `wing_base.wire.h1_exchange`.
namespace wing_wire;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core.io.types;
import core.io.nest;
import core.io.molt;
import core.math;
import core.time.duration;
import core.time.sim;
import core.time.clock;
import core.time.token_bucket;
import core.crypto.ct;
import core.crypto.csprng;
import core.crypto.base64;
import core.ufcs_base;
import rfc.http;
import rfc.h2;
import rfc.tls;
import rfc.huffman;
import http.headers;
import http.headers.chunked;
import http.priority;
import http2.hpack;

import wire.types;
import wire.budget;
import wire.h1;
import wire.hpack;
import wire.h2;
import wire.pipeline;
import wire.service;
import wire.compose;
