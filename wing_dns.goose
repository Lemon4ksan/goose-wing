// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Standalone zero-allocation DNS wire codec, RFC 9460 SVCB/HTTPS, DoH, and LRU cache entrypoint.
// Excludes http, http2, http3, quic, tls, net, auth, cookie, security, client, and server.
namespace wing_dns;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import rfc.dns;
import rfc.http;

import dns.svcb;
import dns.wire;
import dns.cache;
import dns.doh;
import dns.dot;
