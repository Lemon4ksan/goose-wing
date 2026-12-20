// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === Wing Spar Molt Re-export (spar/molt.goose) ===
// Pulls `wing_core` Molt quarantine and bitmask primitives into `wing_spar` without wrappers.
//
// Usage:
//   import .molt;
//   var m = core::MoltSlot { .. };
//   let gen, ok = core::molt_arm(m);
namespace wing_spar;

import core.io.molt;
