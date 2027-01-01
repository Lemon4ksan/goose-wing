// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Standalone 100% Sans-IO TLS 1.3, X.509/PKI, ECH, ML-KEM-768, TlsEndpoint, and generic TlsIoStream<Io>.
// Zero dependency on net, HTTP, QUIC, cookies, or sockets; embeds over any <Io> transport.
namespace wing_tls;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import rfc.http;
import rfc.tls;
import rfc.psl;

import tls.types;
import tls.internal;
import tls.asn1;
import tls.x509;
import tls.pem;
import tls.crl;
import tls.ocsp;
import tls.sct;
import tls.csr;
import tls.key_schedule;
import tls.record;
import tls.ech;
import tls.cert_compression;
import tls.ticket;
import tls.handshake;
import tls.session;
import tls.quic_handshake;
import tls.backend;
import tls.io_stream;
