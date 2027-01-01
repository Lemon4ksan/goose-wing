// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Collision-free Goose Core Systems Library entrypoint (bytes, math, time, compress, crypto, io, ufcs).
// Preferred over `core.goose` for external consumers importing `Lemon4ksan/goose-core@v0.1.3`,
// avoiding package-root collision with `goose-core`'s `core/` subdirectory.
namespace wing_core;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";

import core.math;
import core.time;
import core.gcra;
import core.compress;
import core.crypto;
import core.io;
import core.opt;
import core.secret;
import core.ufcs;
