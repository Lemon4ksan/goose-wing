// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Standardized IETF RFC wire protocol constants and zero-allocation status helpers.
// Exposes a flat `rfc` namespace covering HTTP/1.1, HTTP/2, HTTP/3, QUIC, DNS, TLS 1.3, WebSocket, and gRPC.
namespace wing_rfc;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;

import rfc.http;
import rfc.dns;
import rfc.h2;
import rfc.h3_quic;
import rfc.tls;
import rfc.ws;
import rfc.grpc;
import rfc.psl;
import rfc.huffman_tables_internal;
import rfc.huffman;
