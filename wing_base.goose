// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Thin zero-global, zero-crypto composable root anchor for goose-wing.
// Pair one sourced import (`import wing_base from "github.com/Lemon4ksan/goose-wing@v0.8.0";`)
// with dotted subsystem imports (`import wing_base.dns;`, `import wing_base.tls;`,
// `import wing_base.http2;`, `import wing_base.net;`, `import wing_base.wire;`, etc.)
// so only imported modules enter the generated C with zero `same root` conflicts.
namespace wing_core;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";

import core_base;
