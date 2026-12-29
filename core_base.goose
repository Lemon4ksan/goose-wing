// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// ============================================================================
// Zero-Global, Zero-Crypto Core Subset (core_base.goose)
// ----------------------------------------------------------------------------
//   wing_h1 / wing_spar / zero-global callers
//     -> import core_base; (namespace wing_core)
//   Imports 5 aggregator/leaf roots whose transitive closure covers all 22
//   zero-global, zero-crypto modules (+ `core.math`):
//     - core.io.reactor -> types, ring (-> core.math.{ct,bits,arithmetic,
//       random,hash,flat_index}), pipe
//     - core.io.cursor  -> cursor
//     - core.io.nest    -> nest, molt
//     - core.url.ip     -> ip
//     - core.ufcs_base  -> ufcs_base (-> bytes.{case,trim,search,split,
//       parse,format,utf8}, math.{bits,arithmetic})
//
// Invariant(core-base-isolation):
//   Excludes `core.compress` (`G_BROTLI_DICT_IDX`, `G_CTABLES`), `core.time`
//   (`g_sim`), `core.url.types` (`g_opaque_nonce_counter`), `core.crypto`
//   (`goose-crypto`), `core.bytes.json` (`json;`), and `core.ufcs`.
//
// Usage:
//   import core_base;
//   namespace core = wing_core;
// ============================================================================
namespace wing_core;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";

import core.io.reactor;
import core.io.cursor;
import core.io.nest;
import core.ufcs_base;
