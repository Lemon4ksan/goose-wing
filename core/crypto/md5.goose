// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RFC 1321 MD5 Message-Digest Algorithm backed by SorinS/goose-crypto.
// Used for HTTP Digest Access Authentication (RFC 2617 / RFC 7616 fallback) and Content-MD5 verification.
namespace wing_core;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import crypto.bignum.md5;
import core.crypto.ct;

// Computes 16-byte MD5 digest.
fn md5(data: const u8[:]) -> u8[16] {
    defer secure_scrub_stack();
    return bignum::md5(data); // nosec G401 - legacy protocol hash wrapper
}
