// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Opt-in HTTP/1.1 package entrypoint adding core::csprng_* and core::ct_* (goose-crypto).
// Use wing_h1.goose for zero-crypto, zero-global minimal HTTP/1.1 builds.
namespace wing_h1_crypto;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";

import core.io.types;
import core.io.ring;
import core.io.pipe;
import core.io.reactor;
import core.crypto.ct;
import core.crypto.csprng;

import h1.transport;
import h1.wire;
import h1.router;
import h1.pipeline;
import h1.client;
import h1.fast;
import h1.event_loop;
