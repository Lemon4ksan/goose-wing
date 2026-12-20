// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === Wing Spar Nest Re-export (spar/nest.goose) ===
// Pulls `wing_core` O(1) intrusive Nest pool primitives into `wing_spar` without wrappers.
//
// Usage:
//   import .nest;
//   var fs = core::NestFreeState { .. };
//   let h, ok = core::nest_acquire(slots[..], fs, val);
namespace wing_spar;

import core.io.nest;
