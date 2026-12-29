// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Minimal "Vulkan Pipeline" HTTP/1.1 package entrypoint for goose-wing.
// Zero goose-crypto dependency, zero mutable globals, and 6 C shims per OS
// (core_base, page_mem, page_ring, spsc, tcp, and h1_loop_{linux,portable}).
// Opt into core::csprng_* and core::ct_* via wing_h1_crypto.goose.
namespace wing_h1;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";

import core_base;

import h1.transport;
import h1.wire;
import h1.router;
import h1.pipeline;
import h1.client;
import h1.fast;
import h1.event_loop;
