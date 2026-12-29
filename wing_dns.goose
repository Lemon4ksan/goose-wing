// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Standalone zero-allocation, zero-crypto DNS wire codec, RFC 9460 SVCB/HTTPS, DoH, DoT, and cache.
// Excludes goose-crypto, goose-url, core.compress, http, http2, http3, quic, tls, net, auth, cookie, security.
namespace wing_dns;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core.io.reactor;
import core.math;
import core.time.duration;
import core.time.sim;
import core.time.clock;
import core.ufcs_base;
import rfc.dns;

import dns.svcb;
import dns.wire;
import dns.cache;
import dns.doh;
import dns.dot;
