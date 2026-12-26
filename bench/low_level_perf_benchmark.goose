// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Hardware Cycle Profiling Benchmarks for Core Engine Primitives:
// 1. SPSC Lock-Free Ring (`core::spsc_push` / `core::spsc_pop`).
// 2. HTTP Header Minimal Perfect Hash (`http::identify_known_header`).
// 3. SoA Connection Deadline Sweeper (`server::soa_table_sweep_expired`).
//
// RUN: goose build --cc gcc -O2 -o %t.exe %s
// RUN: %t.exe
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace core = wing_core;
namespace http = wing_http;
namespace server = wing_server;

fn bench_spsc_ring_push_pop(suite: lit::BenchSuite&) {
    lit::bench(suite, "SPSC_Ring_PushPop") { b =>
        var ring, ok = core::spsc_init(1024);
        assert(ok);
        defer core::spsc_close(ring);

        var out_val:  u64 = 0;
        var checksum: u64 = 0;
        lit::bench_set_bytes(b, 8);
        lit::bench_reset_timer(b);
        for k in b.n {
            let expected = (k + 1) as u64;
            let p_ok = core::spsc_push(ring, expected);
            assert(p_ok);
            let po_ok = core::spsc_pop(ring, out_val);
            assert(po_ok && out_val == expected);
            checksum += out_val;
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn bench_header_mph_dispatch(suite: lit::BenchSuite&) {
    lit::bench(suite, "Header_MPH_Dispatch") { b =>
        let hdr_a: const u8[:] = "Content-Length";
        let hdr_b: const u8[:] = "Host";
        var checksum: u64 = 0;
        lit::bench_set_bytes(b, 9);
        lit::bench_reset_timer(b);
        for k in b.n {
            let h = if (k & 1) == 0 { hdr_a } else { hdr_b };
            let id = http::identify_known_header(h);
            checksum += http::header_id_to_bit(id) as u64;
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn bench_soa_deadline_sweep_1k(suite: lit::BenchSuite&) {
    lit::bench(suite, "SoA_Deadline_Sweep_1K") { b =>
        let conns: i64 = 1024;
        var wheel = core::TickTimerWheel { idle_timeout_sec: 15, .. };
        core::tick_timer_advance(wheel, 15);

        var soa_table = server::SoAConnTable { .. };
        for i in conns {
            let slot = server::soa_table_alloc(soa_table, 1000 + i, if i < 512 { 10 } else { 20 });
            assert(slot == i);
        }
        var soa_expired: i64[1024] = [0; 1024];
        var checksum:    u64       = 0;
        lit::bench_set_bytes(b, conns);
        lit::bench_reset_timer(b);
        for _ in b.n {
            let n_exp = server::soa_table_sweep_expired(soa_table, wheel, soa_expired[..]);
            assert(n_exp == 512);
            checksum += n_exp as u64;
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn main() {
    var suite = lit::new_bench_suite("Goose-Wing Low-Level Engine Profiling Suite", 15);
    bench_spsc_ring_push_pop(suite);
    bench_header_mph_dispatch(suite);
    bench_soa_deadline_sweep_1k(suite);
    lit::finish_bench_suite(suite);
}
