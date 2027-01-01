// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Composable dotted WebSocket, SSE, TopicTree, and WebTransport entrypoint (`import wing_base.realtime;`).
namespace wing_realtime;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import rfc.http;
import rfc.ws;
import rfc.h2;
import rfc.h3_quic;
import http;
import net;
import tls;
import tls.session_net;
import tls.backend_net_transport;
import net.transport;
import security;
import wire;

import realtime.internal;
import realtime.ws_pmd_internal;
import realtime.pubsub_wt_internal;
import realtime.ws_deflate;
import realtime.ws_handshake;
import realtime.websocket;
import realtime.ws_live;
import realtime.topic_tree;
import realtime.sse;
import realtime.webtransport;
