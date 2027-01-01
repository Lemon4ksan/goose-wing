// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Composable dotted HTTP/3 and QPACK subsystem entrypoint (`import wing_base.http3;`).
namespace wing_http3;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import rfc.http;
import rfc.h2;
import rfc.h3_quic;
import rfc.huffman;
import http.headers;
import http.priority;
import quic;
import wire.hpack;

import http3.internal;
import http3.types;
import http3.framing;
import http3.qpack_codec;
import http3.qpack_internal;
import http3.qpack;
import http3.stream_internal;
import http3.connection_internal;
import http3.connection;
import http3.edge_session_state;
import http3.edge_session_streams;
import http3.edge_session_events;
import http3.edge_session_response;
import http3.server_session;
