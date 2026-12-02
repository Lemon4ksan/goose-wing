// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Standalone zero-allocation authentication entrypoint: JWT/JWS/JWE, JWKS, PKCE, DPoP, Digest,
// OAuth2 device grant/introspection, and ACME wire helpers.
// Excludes net, tls, http, http2, http3, quic, dns, cookie, client, and server.
namespace wing_auth;

import std;
import json;
import crypto from "SorinS/goose-crypto@v0.9.6";
import core;
import rfc.http;
import rfc.tls;
import rfc.psl;
import security.ssrf;
import tls.x509;
import http.headers;
import http.request;

import auth.digest;
import auth.pkce;
import auth.device_grant;
import auth.introspection;
import auth.dpop;
import auth.jwt;
import auth.jwe;
import auth.jwk;
import auth.jwks;
import auth.acme;
import auth.acme_wire;
import auth.layers;
