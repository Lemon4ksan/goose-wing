// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Goose 6 stackless coroutine async runtime, linear pools, and HTTP/1.1 pipelines.
namespace wing_async;

import std;
import slot_pool;
import wing from "..";
import .protocol;
import .http1;
import .runtime;
