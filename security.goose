// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Composable dotted security policies, CryptoJar, Privacy Pass, and rate limiters (`import wing_base.security;`).
namespace wing_security;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import rfc.http;
import http.headers;
import server.router;

import security.gcra;
import security.crypto_jar;
import security.csrf;
import security.cors;
import security.rate_limiter;
import security.privacypass;
import security.cross_origin_isolation;
import security.layers;
