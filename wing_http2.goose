// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Standalone Sans-IO HTTP/2 framing, HPACK, stream FSM, and HTTP/2 edge session entrypoint.
// Excludes net, tls, http3, quic, dns, cookie, auth, security, client, and server.
namespace wing_http2;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import rfc.http;
import rfc.h2;
import rfc.huffman;

import http.headers;
import http2.internal;
import http2.frames_internal;
import http2.hpack_tables_internal;
import http2.hpack_internal;
import http2.framing;
import http2.frames;
import http2.hpack;
import http2.connection;
import http2.server_session;
