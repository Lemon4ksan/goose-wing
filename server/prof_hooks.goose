// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Weak-linked C profiler hooks overridden by goose-lit/shim/profiler.c when linked.
// ============================================================================
// Weak-Linked Native Profiler Hooks (server/prof_hooks.goose)
// ----------------------------------------------------------------------------
//   extern fn lit_prof_enter / lit_prof_leave / lit_rdtsc -> shim/profiler.c
//
// Usage:
//   let tok = wing_server_prof::lit_prof_enter("stage");
//   wing_server_prof::lit_prof_leave(tok);
// ============================================================================
namespace wing_server_prof;

import std;

extern fn lit_prof_enter(name: const u8[:]) -> i64 = "wing_prof_enter";
extern fn lit_prof_leave(span_tok: i64) = "wing_prof_leave";
extern fn lit_rdtsc() -> u64 = "wing_rdtsc";
