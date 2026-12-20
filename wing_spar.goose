// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Minimal zero-global, zero-[>..] vertical slice of goose-wing:
// Quill offset tape, Effect contract, Airbrake, Molt, Nest, HPACK, H1/H2, ProxyBridge, and Tunnel.
namespace wing_spar;

import std;
import core.math.arithmetic;
import core.math.bits;
import core.math.ct;
import core.math.random;
import core.bytes.case;
import core.bytes.trim;
import core.bytes.search;
import core.bytes.split;
import core.bytes.parse;
import core.bytes.format;
import core.io.cursor;
import core.ufcs_base;
import rfc.huffman_tables_internal;

import spar.quill;
import spar.effect;
import spar.airbrake;
import spar.molt;
import spar.nest;
import spar.hpack;
import spar.h1;
import spar.h2;
import spar.proxy;
import spar.tunnel;
