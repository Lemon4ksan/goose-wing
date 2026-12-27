// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Composable dotted gRPC and Connect protocol subsystem entrypoint (`import wing_base.grpc;`).
namespace wing_grpc;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";
import json;
import core;
import rfc.http;
import rfc.h2;
import rfc.grpc;
import rfc.tls;
import rfc.dns;
import rfc.huffman;
import http;
import http2;
import net;
import tls;
import tls.stream;
import wire;
import client;
import server;

import grpc.internal;
import grpc.connect_internal;
import grpc.constants;
import grpc.framing;
import grpc.status;
import grpc.connect;
import grpc.health;
import grpc.client;
import grpc.server_internal;
import grpc.server_dispatch_internal;
import grpc.server;
