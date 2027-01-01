// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Opt-in share-nothing `SO_REUSEPORT` multi-worker reactor launcher (`serve_workers`).
//
// Intentionally NOT imported by `wing.goose`: Goose's TinyCC JIT (`goose run`) rejects any
// program containing `thread_fn` / `thread_spawn` even when uncalled because TinyCC cannot
// place thread-local storage. Compile executables that import `server.workers` with `goose build`:
//
//   import wing;
//   import server.workers;
//   var srv = server::new_http_server("0.0.0.0", 8080);
//   server::add_static_get_route(srv, "/healthz", "text/plain", "ok");
//   let _ = server::serve_workers(srv, server::ReactorWorkerPoolConfig { worker_count: 4, .. });
// ============================================================================
// Opt-In SO_REUSEPORT Multi-Worker Launcher (server/workers.goose)
// ----------------------------------------------------------------------------
//   ReactorWorkerPoolConfig -> spawn worker threads (goose build only)
//     -> per-worker reactor loop -> destroy_http_server + trim pools on exit
//
// Usage:
//   let cfg = server::ReactorWorkerPoolConfig { worker_count: 4, .. };
//   let _ = server::serve_workers(srv, cfg);
// ============================================================================
namespace wing_server;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core;
import net.accel;
import net.tcp;
import .server;
import .reactor;

namespace core = wing_core;
namespace net = wing_net;

// Share-nothing `SO_REUSEPORT` multi-worker pool configuration for `serve_workers`.
// Executables importing `server.workers` must be compiled with `goose build` (TinyCC lacks TLS).
struct ReactorWorkerPoolConfig {
    worker_count:               i32                   = 0,
    max_connections_per_worker: i64                   = 0,
    listen_backlog:             i32                   = 128,
    tcp_nodelay:                bool                  = true,
    accel_mode:                 net::ReactorAccelMode = net::ReactorAccelMode.Auto,
}

struct ReactorWorkerResult {
    served: i64 = 0,
}

thread_fn reactor_reuseport_worker(srv_cfg: HttpServer, max_connections: i64) {
    var srv = srv_cfg;
    defer {
        destroy_http_server(srv);
        trim_server_thread_pools();
    }
    srv.so_reuseport = true;
    let lfd = reactor_listen_accelerated(srv, srv.listen_backlog);
    guard lfd > 0 else {
        qput(ReactorWorkerResult { served: 0 });
        return;
    }
    defer net::tcp_close(lfd);
    let served = serve_reactor(srv, lfd, max_connections);
    qput(ReactorWorkerResult { served: served });
}

// Spawns share-nothing `SO_REUSEPORT` reactor threads over `srv`'s host, port, and routes.
// Each worker binds its own listener FD, `SoAConnTable`, `ReactorWorkerContext`, and H2/TLS pools.
// Requires `goose build`: TinyCC (`goose run`) cannot place thread-local storage for `thread_spawn`.
fn serve_workers(
    srv: const HttpServer&,
    cfg: ReactorWorkerPoolConfig = ReactorWorkerPoolConfig { .. },
) -> i64 {
    let eff_workers = if cfg.worker_count > 0 {
        cfg.worker_count as i64
    } else {
        max(1, hardware_threads())
    };
    var worker_srv = srv;
    worker_srv.so_reuseport = true;
    worker_srv.listen_backlog = if cfg.listen_backlog > 0 { cfg.listen_backlog } else { srv.listen_backlog };
    worker_srv.tcp_nodelay = cfg.tcp_nodelay;
    worker_srv.accel_mode = cfg.accel_mode;

    let max_per_wk = max(0, cfg.max_connections_per_worker);
    let want_fds = min(max(4096, goose_core::mul_sat_u64(eff_workers as u64, max_per_wk as u64) as i64), 65536);
    let _ = net::fdtable_reserve(want_fds as i32);

    var ids: i64[>..] = [];
    for _ in eff_workers {
        ids.push(thread_spawn(reactor_reuseport_worker, worker_srv, cfg.max_connections_per_worker));
    }
    var total_served: i64 = 0;
    for _ in eff_workers {
        let res = qget<ReactorWorkerResult>();
        if res.served > 0 {
            total_served = if total_served <= goose_core::I64_MAX - res.served {
                total_served + res.served
            } else {
                goose_core::I64_MAX
            };
        }
    }
    for id in ids {
        thread_wait(id);
    }
    return total_served;
}
