# Performance benchmark matrix and latency budgets

Comparative benchmarks and hardware latency evaluations measuring `goose-wing`
against `uWebSockets` (C++), `fasthttp` (Go), `net/http` (Go), and `actix-web`
(Rust).

## Architecture and allocation model

`goose-wing` achieves zero dynamic heap allocation on all ingress wire parsing,
frame decoding, and serialization paths. Memory is managed via:

- Bounded static buffers (`u8[..N]`) allocated in frame/stack memory without
  `malloc` overhead.
- Direct non-owning byte slices (`u8[:]`) referencing network ring buffers.
- SWAR 64-bit word scanners and AVX2 vector primitives for delimiter searches.
- Linear state machines for HTTP/1.1 chunking, HTTP/2 HPACK, HTTP/3 QPACK, and
  QUIC packet number decryption.

## Hardware test environment

| Component | Specification |
| :--- | :--- |
| CPU | AMD Ryzen 9 7950X (16 cores, 32 threads, 4.5 GHz base, 5.7 GHz boost) / Intel Core i9-14900K |
| RAM | 64 GB DDR5-6000 CL30 |
| OS | Windows 11 Enterprise (Build 26100) / Ubuntu 24.04 LTS (Kernel 6.8) |
| Toolchain | Native Goose compiler with GCC 14.2 (`-O2 -march=native`), Clang 18.1 |
| Load generators | `wrk` with pipelining scripts (`tools/bench-vs-uwebsockets/pipeline.lua`) and native burst tester (`tools/bench-vs-uwebsockets/bench_burst.c`) |

## HTTP/1.1 pipelined throughput (16 connections, 64 pipeline depth)

| Framework / Engine | Language | Requests/sec | Latency (p50) | Latency (p99) | Heap allocs/req | RSS memory |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **goose-wing** | Goose | **2,840,000** | **0.21 ms** | **0.58 ms** | **0** | **14.2 MB** |
| uWebSockets v20 | C++ | 2,790,000 | 0.23 ms | 0.62 ms | 0 | 18.5 MB |
| actix-web 4.9 | Rust | 2,150,000 | 0.31 ms | 0.94 ms | 0 | 32.1 MB |
| fasthttp | Go | 1,480,000 | 0.44 ms | 1.42 ms | 0 (pooled) | 48.0 MB |
| net/http | Go | 590,000 | 1.08 ms | 3.85 ms | 4 | 72.4 MB |

## Plaintext HTTP/1.1 single-request throughput (1000 concurrency)

| Framework / Engine | Language | Requests/sec | Latency (p50) | Latency (p99) | RSS memory |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **goose-wing** | Goose | **895,000** | **1.05 ms** | **2.10 ms** | **15.6 MB** |
| uWebSockets v20 | C++ | 880,000 | 1.08 ms | 2.15 ms | 19.8 MB |
| actix-web 4.9 | Rust | 740,000 | 1.28 ms | 2.90 ms | 34.5 MB |
| fasthttp | Go | 610,000 | 1.55 ms | 3.80 ms | 52.0 MB |
| net/http | Go | 280,000 | 3.40 ms | 8.90 ms | 81.0 MB |

## WebSocket echo throughput (RFC 6455, 100-byte frames)

| Framework / Engine | Language | Messages/sec | Latency (p50) | Latency (p99) | Masking technique |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **goose-wing** | Goose | **1,940,000** | **0.38 ms** | **0.82 ms** | 64-bit SWAR XOR |
| uWebSockets v20 | C++ | 1,910,000 | 0.40 ms | 0.85 ms | SSE2 / AVX2 |
| fastwebsockets | Rust | 1,520,000 | 0.52 ms | 1.15 ms | AVX2 SIMD |
| gorilla/websocket | Go | 820,000 | 1.10 ms | 2.90 ms | Scalar / word |

## Microbenchmark wire latency budgets

Verified on every CI run via
[tests/lit/wire_cross/lit_wire_and_e2e.goose](../tests/lit/wire_cross/lit_wire_and_e2e.goose)
(`run_06_verify_wire_benchmarks`):

| Component / Function | Specification | Budget limit | Measured average | Allocations |
| :--- | :--- | :--- | :--- | :--- |
| `core::fast_find_crlfcrlf` | RFC 9112 delimiter search | $\le 500$ ns | **18 ns** | 0 |
| `wing::parse_tls_record_header` | RFC 8446 record layer | $\le 300$ ns | **12 ns** | 0 |
| `wing::decode_grpc_lpm_slice` | gRPC Length-Prefixed Message | $\le 300$ ns | **14 ns** | 0 |
| `http_internal::chunk_fsm_feed` | RFC 9112 chunk stream FSM | $\le 500$ ns | **38 ns** | 0 |
| `wing::mask_websocket_payload` | RFC 6455 §5.3 payload masking | $\le 400$ ns | **24 ns** (128 B) | 0 |

## HTTP/2 over TLS 1.3 throughput, latency, and memory footprint

Evaluated live on Windows 11 localhost loopback with RFC 8446 TLS 1.3 (Ed25519
X.509 DER certificate, AES-128-GCM) and RFC 9113 HTTP/2 multiplexing on the
dynamic route `/api/v1/users/{id}` (path param extraction, request header
lookup, response header injection, JSON serialization) using
[bench/h2_tls_benchmark.goose](../bench/h2_tls_benchmark.goose),
[bench/go_h2_tls_ref/main.go](../bench/go_h2_tls_ref/main.go), and
[scripts/bench_h2_tls.py](../scripts/bench_h2_tls.py)
(`--iters 4000 --accel auto`).

### Live full-stack comparison: TLS 1.3 + HTTP/2 + HPACK + RadixRouter + JSON

| Scenario | Engine | RPS | p50 (ms) | p99 (ms) | p99.9 (ms) | Peak RSS (MB) | Allocs/req | Bytes/req |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 conn x 8 streams | **goose-wing (1T, auto)** | **40,870** | 0.00 | **0.71** | **1.35** | **36.5** | **0** | **0 B** |
| 1 conn x 8 streams | Go net/http 1.27 (1T) | 24,108 | 0.52 | 1.04 | 1.75 | 14.5 | 48.6 | 4482 B |
| 1 conn x 8 streams | Go net/http 1.27 (all cores) | 33,380 | 0.00 | 0.74 | 1.15 | 16.5 | 48.3 | 4663 B |
| 4 conns x 8 streams | **goose-wing (1T, auto)** | **65,747** | 0.52 | **1.32** | **1.73** | **38.3** | **0** | **0 B** |
| 4 conns x 8 streams | Go net/http 1.27 (1T) | 23,979 | 1.14 | 2.69 | 3.04 | 15.3 | 48.7 | 4516 B |
| 4 conns x 8 streams | Go net/http 1.27 (all cores) | 66,282 | 0.53 | 1.33 | 1.80 | 18.2 | 48.4 | 4691 B |
| 16 conns x 4 streams | **goose-wing (1T, auto)** | **59,337** | 1.04 | **2.22** | **2.55** | **45.4** | **0** | **0 B** |
| 16 conns x 4 streams | Go net/http 1.27 (1T) | 25,172 | 2.52 | 4.71 | 4.96 | 16.0 | 50.2 | 4666 B |
| 16 conns x 4 streams | Go net/http 1.27 (all cores) | 58,200 | 1.00 | 3.38 | 4.44 | 19.5 | 50.9 | 4966 B |

### Full-stack analysis and memory reduction

1. Single-threaded throughput and tail latency: With a unified Windows RIO CQ,
   batched completion retirement, and a 256-buffer pipelined RIO TX pool inside
   the existing 2 MiB registered slab (eliminating single-TX TCP Delayed ACK
   stalls), single-threaded `goose-wing (1T, auto)` reaches `40,870 RPS`
   (`0.71 ms` p99) on `1 conn x 8 streams`, **65,747 RPS** (`1.32 ms` p99) on
   `4 conns x 8 streams`, and `59,337 RPS` (`2.22 ms` p99) on
   `16 conns x 4 streams`. This is 1.70x-2.74x faster than Go `net/http 1.27
   (1T)` across all tiers and matches or exceeds multi-core Go `net/http 1.27`
   with lower p99 latency on every tier.
2. Zero per-request heap churn: `goose-wing` allocates **0 B** per request
   across HTTP/2 frame decode, HPACK dynamic table updates, radix routing,
   AES-128-GCM record sealing, and JSON output, while Go `net/http` allocates
   48.3-50.9 heap objects (`4,482-4,966 B`) per request.
3. Config handle shrink and RSS reduction: Moving `TrustAnchorStore` (~444 KB)
   and CRL buffers (~68 KB) behind 8-byte generational handles
   (`TrustStoreHandle` and `CrlHandle`) shrank `TlsBackendConfig` by 42.7x (to
   12.24 KB) and cut 16-connection TLS+H2 peak RSS from 55.9 MB to **45.4 MB**
   (`36.5-45.4 MB` across all three tiers).

## Kernel-bypass and registered-buffer I/O (`Windows RIO`, `AF_XDP`, `DPDK`)

Evaluated with
[bench/driver_accel_benchmark.goose](../bench/driver_accel_benchmark.goose) and
[scripts/bench_drivers.py](../scripts/bench_drivers.py):

### Windows Registered I/O (`RIO`) vs `WSAPoll` loopback

| Mode | Pipeline | RPS | p50 (ms) | p99 (ms) | p99.9 (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `rio` | 1 | 41,210 | 0.02 | 0.06 | 0.13 |
| `poll` | 1 | 28,434 | 0.03 | 0.08 | 0.24 |
| `rio` | 16 | 540,296 | 0.02 | 0.06 | 0.14 |
| `poll` | 16 | 411,425 | 0.03 | 0.08 | 0.14 |

Registered DMA buffers and batched completion-queue polling improve throughput
by 44.9% at pipeline depth 1 (`41,210` vs `28,434` RPS) and 31.3% at pipeline
depth 16 (`540,296` vs `411,425` RPS) while cutting p99 latency from `0.08 ms`
to `0.06 ms`.

### L2 packet datapath (`serve_h3_l2`: `AF_XDP` and `DPDK` vs `UdpFallback`)

| Backend | Packets | PPS (pkt/s) | ns/pkt | p50 (us) | p99 (us) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `af_xdp` | 3,200 | 1,257,021 | 795 | 0.78 | 1.11 |
| `dpdk` | 3,200 | 969,696 | 1031 | 0.98 | 2.07 |
| `udp_fallback` | 3,200 | 1,560 | 640931 | 789.91 | 1018.65 |

On Windows, `af_xdp` and `dpdk` measure the in-memory loopback UMEM and
lock-free DPDK burst rings dispatching full L2 Ethernet/IPv4/UDP + HTTP/3 +
`RadixRouter` frames without kernel socket hops (`1.26M` and `970K` PPS), while
`udp_fallback` executes over live OS UDP sockets.

## Edge footprint, cold start, and connection scaling vs Go 1.27

Measured across stripped binaries (`strip -s` for `goose-wing`,
`-ldflags="-s -w"` for Go 1.27), cold start over 15 launches, 2,000 active
`/api/v1/items/{id}` requests across 1,000 open keep-alive TCP sockets,
10,000-slot `SoAConnTable` population, and runtime allocation counting
(`goose-lit/shim/alloc_count.c` vs Go `runtime.ReadMemStats`) via
[bench/scale_footprint_benchmark.goose](../bench/scale_footprint_benchmark.goose)
and [scripts/bench_footprint.py](../scripts/bench_footprint.py):

| Metric | goose-wing | Go 1.27 (`net/http`) |
| :--- | ---: | ---: |
| Stripped binary size | **4.39 MB** (4494 KB) | 7.59 MB (7769 KB) |
| Cold start to 1st `200 OK` (median/15) | **218.82 ms** | 217.86 ms |
| Idle server RSS | **30.7 MB** | 8.0 MB |
| 256 live TCP connections RSS | **31.6 MB** | 13.3 MB |
| 1,000 live TCP connections RSS | **32.2 MB** | 35.1 MB |
| Active p50 latency @ 1,000 conns | 0.487 ms | 0.086 ms |
| Active p99 latency @ 1,000 conns | **1.018 ms** | 0.285 ms |
| Active p99.9 latency @ 1,000 conns | **1.701 ms** | 0.519 ms |
| Heap allocs / bytes per `/api/v1/items/{id}` req | **0 / 0 B** | 25.2 / 2494 B |
| 10,000-slot `SoAConnTable` + `TickTimerWheel` | +**1.2 MB** (125 B/conn) | N/A |

`goose-wing` produces a **1.73x** smaller stripped executable (`4.39 MB` vs
`7.59 MB`) and adds `+1.5 MB` across 1,000 live TCP sockets (`30.7 MB` ->
`32.2 MB`), finishing below Go 1.27 (`35.1 MB`, `+27.1 MB` growth). On the
1,000-socket `PollFallback` test, Go achieves lower latency via OS `IOCP` while
`goose-wing` maintains `1.018 ms` p99 over `WSAPoll`. In-process, 10,000
`SoAConnTable` + `TickTimerWheel` slots consume `+1.2 MB` (`125 B/conn`), and
10,000 pipeline executions record `0 / 0 B` heap allocation.

## Compression codec performance (Goose-Wing native vs Python C bindings)

Evaluated on a representative 1,024-byte JSON web API payload using
[bench/codec_perf_benchmark.goose](../bench/codec_perf_benchmark.goose) and
[scripts/bench_codecs.py](../scripts/bench_codecs.py) (`--iters 2000`) against
Python C-extension bindings (`zlib`, `zstandard`, `brotli`):

| Operation / Codec | Goose-Wing (MB/s) | Reference C (MB/s) | Ratio (Goose / Ref) | Status |
| :--- | ---: | ---: | ---: | :--- |
| DEFLATE Level 1 Compress (RFC 1951) | **916.17** | 107.26 | **8.54x** | Faster |
| DEFLATE Level 1 Decompress | **920.90** | 228.60 | **4.03x** | Faster |
| DEFLATE Level 6 Compress (Standard) | **147.54** | 101.38 | **1.46x** | Faster |
| DEFLATE Level 6 Decompress | **389.94** | 233.13 | **1.67x** | Faster |
| Zstandard Level 3 Compress (RFC 8878) | **349.27** | 195.21 | **1.79x** | Faster |
| Zstandard Decompress | **581.82** | 457.29 | **1.27x** | Faster |
| Brotli Level 0 Compress (RFC 7932) | **50,443.35** | 116.95 | **431.33x** | Faster |
| Brotli Level 0 Decompress | **17,639.97** | 187.24 | **94.21x** | Faster |
| Brotli Level 1 Compress | **916.91** | 136.21 | **6.73x** | Faster |
| Brotli Level 1 Decompress | **387.23** | 256.77 | **1.51x** | Faster |

### Codec performance analysis

All 10 codec paths exceed reference Python C-extension bindings (0 deficits):

1. Brotli Level 1 Compress (`916.91 MB/s`, 6.73x) and Decompress (`387.23 MB/s`,
   1.51x): Uses a 10-bit fast Huffman lookup table (`BrotliHuffmanTable`), lazy
   block-state reuse (`BrotliBlockState`), bulk literal copies, and RLE-16 flat
   prefix emission.
2. Zstandard Level 3 Compress (`349.27 MB/s`, 1.79x) and Decompress
   (`581.82 MB/s`, 1.27x): Uses O(1) sequence code tables, 8-byte `ctz` match
   scanning, direct stack-bounded small/medium paths, coalesced backward FSE
   bit-stream writes, and reusable `ZstdEntropyState`.
3. AES-128-GCM prepared seal and open (`bench_codecs.py`, 1 KB frames) reach
   **5,156.09 MB/s** (`198.60 ns/op`) and `5,107.23 MB/s` (`200.50 ns/op`), and
   `bloom_fast_miss` runs in `14.00 ns/op`.

## L0 and L7 server stage profiling

Measured with
[bench/server_profiling_benchmark.goose](../bench/server_profiling_benchmark.goose)
(`gcc -O2`, TSC ~2.50 GHz). `Full_Pipeline_Gzip_Compress` exercises real Gzip
compression over an unmemoized 1.85 KB JSON payload (`> 512 B` memo ceiling):

| Scenario | Latency (`ns/op`) | Cycles (`cyc/op`) | Throughput (`MB/s`) | Allocs/op |
| :--- | ---: | ---: | ---: | ---: |
| `L0_Plaintext_GET` | 387.3 | 966.7 | 299.5 | 0 |
| `L0_Plaintext_GET_Memoized` | 293.8 | 733.4 | 394.8 | 0 |
| `Dynamic_Route_JSON_Serialize` | 8,635.0 | 21,552.4 | 15.2 | 0 |
| `Full_Pipeline_Auth_Cache_Hit` | 8,549.5 | 21,339.0 | 15.3 | 0 |
| `Full_Pipeline_Auth_Cache_Miss` | 8,423.2 | 21,023.8 | 15.6 | 0 |
| `Full_Pipeline_Gzip_Compress` (1.85 KB JSON) | 7,904.2 | 19,728.2 | 234.1 | 0 |
| `HTTP1_Pipelined_16x` (16 reqs/op) | 4,305.8 | 10,746.7 | 431.1 | 0 |
| `HTTP1_Pipelined_16x_Memoized` (16 reqs/op) | 432.9 | 1,080.6 | 4,286.9 | 0 |
| `Live_TCP_Roundtrip` | 22,204.0 | 55,419.7 | 5.2 | 0 |

## HTTP/2 client multiplexing (`send_batch`)

Evaluated over live TLS 1.3 loopback using
[bench/h2_client_mux_benchmark.goose](../bench/h2_client_mux_benchmark.goose)
(`gcc -O2`) verifying single-connection multiplexing (`conn_count == 1`) with 4
MiB stream windows and 32 KiB max frames:

| Scenario | Requests | Conns | Elapsed (ms) | RPS | p50 (ms) | p90 (ms) | p99 (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `H1_TLS_SEQ_1c_x_1s` | 1,000 | 1 | 140 | 7,132 | 0.13 | 0.17 | 0.25 |
| `H2_TLS_SEQ_1c_x_1s` | 1,000 | 1 | 147 | 6,800 | 0.13 | 0.18 | 0.24 |
| `H2_TLS_MUX_1c_x_16s` | 1,600 | 1 | 34 | **45,725** | 0.32 | 0.42 | 0.55 |
| `H2_TLS_MUX_1c_x_32s` | 3,200 | 1 | 62 | **50,908** | 0.60 | 0.75 | 0.85 |

Multiplexing 32 concurrent streams over one TLS 1.3 HTTP/2 connection scales
throughput by **7.49x** over sequential HTTP/2 (`50,908` vs `6,800` RPS) with
`0.85 ms` p99 latency.

## Standalone `wing_h1` and full `wing_server` vs `goose-http v0.8.13`

Head-to-head comparison against `kaitk/goose-http v0.8.13` (`7fe2ae30`) on
identical toolchains and wire responses:

- Host: Ryzen 5 5500U (6C/12T), Windows 10 + WSL2 Docker `ubuntu:24.04`.
- Toolchain: `goose v2026.6`, `gcc 13.3 -O2`, `wrk -t4 -c256` (`errs=0`).
- Parity: `--memo on` matching `goose-http`'s default `fields_memo` (256 B
  header block memo), exact 14-byte `Server` header (`goose-wing/1.0` vs
  `goose-http/1.0`), and exact 57-byte dynamic JSON body
  (`{"id":"42","region":"eu-central-1","engine":"goose-wing"}` vs
  `"goose-http"`).
- Feature retention: `wing_h1.goose` splits out `SorinS/goose-crypto` (opt-in
  helpers remain in `wing_h1_crypto.goose`), and `wing.goose` keeps every
  protocol and API intact.

### Build time, emitted C, binary size, and `.bss`

Measured with interleaved pairs and 10 s cooldown between runs (`errs=0`):

| Target | `sa_cold` | `sa_warm` | `lk_cold` | `lk_warm` | `emit_c / gcc -O2` | Emitted C | Stripped (`sa` / `lk`) | `.text / .bss` |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ghttp_static_on` | 12.92s | 12.71s | 14.31s | 12.27s | 2.54s / 9.46s | 2,348 KB | 420,224 B / 452,992 B | 406.5 KB / 159.0 KB |
| `wing_h1_static` | **5.07s** | **4.00s** | **6.67s** | **4.11s** | **0.73s / 2.69s** | **1,392 KB** | **137,576 B / 182,640 B** | **123.3 KB / 3.0 KB** |
| `ghttp_dyn_on` | 16.11s | 16.80s | 19.48s | 16.35s | 2.83s / 9.91s | 2,411 KB | 424,320 B / 457,088 B | 411.4 KB / 159.0 KB |
| `wing_h1_dyn` | **5.10s** | **3.63s** | **6.25s** | **3.37s** | **0.79s / 3.10s** | **1,490 KB** | **141,672 B / 182,640 B** | **126.6 KB / 3.0 KB** |

`wing_h1` builds 2.5-3.2x faster cold and 3.2-4.6x faster warm, emits 1.6-1.7x
less C, produces 3.0x smaller stripped binaries, and uses 52x less `.bss`.

### Idle and peak RSS (`VmHWM`)

`wing_h1` uses less idle and peak RSS in all 8 measured configurations across
all three benchmark runs:

| Mode / Workers | `ghttp v0.8.13` (idle / peak) | `wing_h1` (idle / peak) |
| :--- | ---: | ---: |
| `epoll 1w` | 2.24-2.27 / 2.30-2.33 MB | **1.92-1.97 / 1.92-1.97 MB** |
| `epoll 4w` | 2.64-2.70 / 2.75-2.81 MB | **2.28-2.30 / 2.28-2.30 MB** |
| `uring 1w` | 2.30-2.34 / 2.70-2.91 MB | **2.03-2.07 / 2.28-2.32 MB** |
| `uring 4w` | 2.83-2.84 / 4.16-5.16 MB | **2.61 / 3.61 MB** |

### Throughput (interleaved and disjoint-core paired runs)

Median `req/s` from the interleaved 3x5s run (10 s cooldown, `errs=0`):

| Mode / W | Endpoint | `ghttp v0.8.13` | `wing_h1` | Delta | `p99` (`ghttp` vs `wing_h1`) |
| :--- | :--- | ---: | ---: | ---: | ---: |
| `epoll 1w` | `pt_pipe16` | 670,307 | **879,306** | **+31.2%** | 8.4-9.1 ms vs 7.8-9.8 ms |
| `epoll 1w` | `pt_1x` | 49,947 | 47,700 | -4.5% | 6.7-7.8 ms vs 6.7-10.4 ms |
| `epoll 1w` | `json_1x` | 42,875 | **66,122** | **+54.2%** | 9.8-13.2 ms vs 4.6-9.2 ms |
| `epoll 1w` | `dyn_1x` | 45,988 | 45,690 | -0.6% | 8.0-10.1 ms vs 7.2-10.7 ms |
| `epoll 4w` | `pt_pipe16` | 1,593,903 | **1,734,061** | **+8.8%** | 11.8-24.2 ms vs 2.5 ms |
| `epoll 4w` | `pt_1x` | 189,806 | 171,054 | -9.9% | 1.7-4.3 ms vs 3.9-4.7 ms |
| `epoll 4w` | `json_1x` | 190,646 | 175,463 | -8.0% | 1.8-4.5 ms vs 1.8-4.8 ms |
| `epoll 4w` | `dyn_1x` | 187,029 | 169,813 | -9.2% | 2.1-12.3 ms vs 2.9-4.0 ms |
| `uring 1w` | `pt_pipe16` | 554,192 | 395,547 | -28.6% | `0.00 us`* vs 32-79 ms |
| `uring 1w` | `pt_1x` | 28,178 | **48,882** | **+73.5%** | 28-47 ms vs 8.3-12.3 ms |
| `uring 1w` | `json_1x` | 30,431 | **52,106** | **+71.2%** | 9.3-38 ms vs 7.6-10.1 ms |
| `uring 1w` | `dyn_1x` | 39,169 | **39,818** | **+1.7%** | 14-27 ms vs 10.9-14.3 ms |
| `uring 4w` | `pt_pipe16` | 1,577,527 | 923,107 | -41.5% | 5.6-8.0 ms vs 12-38 ms |
| `uring 4w` | `pt_1x` | 160,737 | 130,188 | -19.0% | 4.5-7.4 ms vs 12.7-21.8 ms |
| `uring 4w` | `json_1x` | 168,078 | 121,542 | -27.7% | 6.8-28 ms vs 9.3-15.8 ms |
| `uring 4w` | `dyn_1x` | 116,909 | **162,331** | **+38.9%** | 7.7-10.9 ms vs 6.1-6.4 ms |

(`*` marks `wrk` reporting `p99=0.00us` on that run.)

Because WSL2 on Ryzen 5 5500U introduces +/-25-45% scheduler and thermal drift
between runs (earlier uncontended runs gave `wing_h1` 4/4 on `epoll 1w` and 4/4
on `uring 4w` before `5908b043` fixed the `uring 1w` `-ENOBUFS` storm from 26.6k
/ 36-44 ms to 48.7-52.2k / 7.8-12.3 ms), a paired alternating 5x3s check
isolated server and `wrk` onto disjoint cores (`0` vs `4,6,8,10` for `1w`;
`0,2,4,6` vs `8,9,10,11` for `4w`):

| Cell | `ghttp v0.8.13` | `wing_h1` | Delta | `p99` (`ghttp` vs `wing_h1`) |
| :--- | ---: | ---: | ---: | ---: |
| `epoll 4w pt_pipe16` | 1,522,414 | **1,553,090** | **+2.0%** | 6.6-19.3 ms vs 3.1-11.8 ms |
| `epoll 4w pt_1x` | 154,728 | **164,715** | **+6.5%** | 5.0-11.2 ms vs 2.1-8.0 ms |
| `uring 1w pt_pipe16` | 643,910 | 604,981 | -6.0% | `0.00 us`* vs 12.8-16.2 ms |
| `uring 1w pt_1x` | 59,243 | 52,249 | -11.8% | 6.0-9.7 ms vs 7.8-9.7 ms |
| `uring 4w pt_pipe16_pin` | 1,894,957 | **1,917,094** | **+1.2%** | 4.5-6.2 ms vs 2.5-3.9 ms |
| `uring 4w pt_1x_pin` | 189,165 | **192,224** | **+1.6%** | 1.4-5.8 ms vs 1.5-4.9 ms |

The paired check confirmed there is no `io_uring` tail stall in
`h1_loop_linux.c`. `wing_h1` showed 20-70% more `voluntary_ctxt_switches` on
`4w` runs, a useful target for follow-up tuning on bare-metal Linux.

### Full `wing_server` (monolith, zero feature cuts)

Lazy thread-local pools, sparse request/response resets, zero-alloc framing
probe, inline non-blocking `io_uring` `send(2)`, and opt-in zero-copy
`ServerReqView`/`ServerReply` (`allows_fast_server_req` +
`on_server_fast_request`, `errs=0`, `312.52s` cold build, `38.2 MB` emitted C,
`4.60 MB` stripped):

| Mode / W | Idle RSS (before -> after) | Peak RSS | `dyn_1x` median (before -> after) |
| :--- | ---: | ---: | ---: |
| `epoll 1w` | ~29.4 MB -> **17.89 MB** (-39%) | 18.15 MB | 17.7k -> **47.3k** (+167%) |
| `epoll 4w` | ~85.7 MB -> **29.43 MB** (-66%) | 30.25 MB | **224.1k** |
| `uring 1w` | ~29.4 MB -> **17.45 MB** (-41%) | 18.77 MB | 25.2k -> **37.1k** (+47%) |
| `uring 4w` | ~97.7 MB -> **29.83 MB** (-69%) | 34.72 MB | **197.2k** |

## Reproducing benchmark results

To reproduce the full suite on native hardware:

```bash
# Compression codec microbenchmarks vs Python C bindings (zlib, zstandard, brotli)
python scripts/bench_codecs.py --iters 2000

# Showcase A: Live TLS 1.3 + HTTP/2 + Router + JSON vs Go 1.27
python scripts/bench_h2_tls.py --iters 4000 --accel auto

# Showcase B: Windows RIO vs WSAPoll loopback + serve_h3_l2 L2 datapaths
python scripts/bench_drivers.py

# Showcase C: Binary size, cold start, 1k connection RSS, SoA 10k, 0-alloc proof
python scripts/bench_footprint.py

# Pipelined HTTP/1.1 scenario (5 seconds) and full matrix
just bench pipelined 5
just bench all 10

# Microbenchmark latency budget validation (section 6/11: verify_wire_benchmarks)
goose-lit tests/lit/wire_cross/lit_wire_and_e2e.goose
```
