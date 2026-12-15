// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// URL parsing, normalization, and origin handling (WHATWG URL Standard, RFC 3986, RFC 5952).
namespace wing_core;

import std;

import core.url.types;
import core.url.ip;
import core.url.nfc;
import core.url.idna;
import core.url.path;
import core.url.psl_dafsa;
import core.url.origin;
import core.url.parser;
import core.url.query;
