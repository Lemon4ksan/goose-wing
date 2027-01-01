// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Composable dotted QUIC transport subsystem entrypoint (`import wing_base.quic;`).
namespace wing_quic;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import rfc.http;
import rfc.h3_quic;
import rfc.tls;
import rfc.psl;
import http.headers;
import wing_tls;
import security.gcra;
import security.rate_limiter;

import quic.internal;
import quic.packet_internal;
import quic.packet;
import quic.frames_internal;
import quic.frames_demux_internal;
import quic.transport_params_internal;
import quic.frames;
import quic.nat_discovery;
import quic.multipath;
import quic.migration;
import quic.dplpmtud;
import quic.stream;
import quic.flow_control;
import quic.AckFrame;
import quic.bbr;
import quic.conn_internal;
import quic.conn_crypto_internal;
import quic.connection;
import quic.endpoint_core_internal;
import quic.server_endpoint;
import quic.endpoint_conn;
import quic.endpoint_rx;
import quic.endpoint_tx;
import quic.endpoint_api;
import quic.endpoint;
