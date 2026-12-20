// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Verification of wing_spar end-to-end DST harness across H2, ProxyBridge, and H1.
// RUN: goose build -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s
// CHECK: SPAR_DST_S1_MUX_OK
// CHECK: SPAR_DST_S2_SPLIT1_OK
// CHECK: SPAR_DST_S3_JITTER_OK
// CHECK: SPAR_DST_S4_SLOWLORIS_OK
// CHECK: SPAR_DST_S5_RAPID_RESET_OK
// CHECK: SPAR_DST_S6_SMUGGLE_CLTE_OK
// CHECK: SPAR_DST_ALL_OK

import std;
import wing_spar from "../..";

namespace spar = wing_spar;

fn main() {
    let ok = spar::run_spar_dst_suite(0x5A17C0FFEE123456);
    assert(ok);
    print("SPAR_DST_ALL_OK\n");
}
