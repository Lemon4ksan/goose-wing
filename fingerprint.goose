// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Composable dotted JA4, p0f, Akamai H2, and TLS profile entrypoint (`import wing_base.fingerprint;`).
namespace wing_fingerprint;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import rfc.http;
import rfc.h2;
import rfc.tls;
import http;
import http2;

import fingerprint.internal;
import fingerprint.akamai_internal;
import fingerprint.p0f_internal;
import fingerprint.ja4;
import fingerprint.p0f;
import fingerprint.akamai;
import fingerprint.profile;
