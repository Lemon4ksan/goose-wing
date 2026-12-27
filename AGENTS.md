# Agent rules and repository architecture (Part 1 of 2)

This file (`AGENTS.md`) and [`.agents/AGENTS.md`](file:///.agents/AGENTS.md)
form the `goose-wing` rulebook. Both load into `<user_rules>`; keep each under
10.8 KB (hard cap: 13.5 KB).

- **Part 1 (`AGENTS.md`)**: External packages, namespace split, module map,
  import traps, glossary, canonical primitives, and Goose idioms.
- **Part 2 ([`.agents/AGENTS.md`](file:///.agents/AGENTS.md))**: CI,
  `goose-dev`, `goose-lit`, anti-shredding, Rules 1-19, logbook tags, RFC
  citations, and geometry.

## External packages and namespace split

`goose-wing` uses five external packages plus `goose-crypto`:

| Package | Namespace / CLI | Scope |
|---|---|---|
| `Lemon4ksan/goose-core@v0.1.0` | `goose_core::` | Zero-global bytes, SWAR, trim/split, dec/hex codec, UTF-8, JSON, checked/sat math, endian, `WyRand`, CRC32 |
| `Lemon4ksan/goose-url@v0.1.0` | `url::` | WHATWG URL parse/origin/query, IDNA/NFC, IP/CIDR, PSL DAFSA, 3-tier SSRF (`url::SsrfPolicy`, `ssrf_check*`) |
| `Lemon4ksan/goose-path@v0.1.0` | `goose_path::` | Path helpers (`cli/`) |
| `Lemon4ksan/goose-cli@v0.1.0` | `cli::` | CLI arg/terminal helpers (`cli/`) |
| `Lemon4ksan/goose-dev@v0.1.0` | `goose-dev` | Governance CLI (`licensing`, `logbook`, `lint-invariants`, `verify-lean`, `evolve`, `check-zero-bce`, `ratchet`) |
| `SorinS/goose-crypto@v1.0.0` | `bignum::` | Constant-time crypto (`core/crypto/*`, `tls/pq_*`) |

- Keep sourced import strings identical across standalone roots
  (`"Lemon4ksan/..."`, `"SorinS/..."`).
- Namespace split: `core::` (`wing_core`) owns I/O, compression, hashing, time,
  constant-time crypto (`ct_eq_bytes`, `ct_eq_tag*`, `secure_zeroize_*`), and
  UFCS bridges; `goose_core::` owns pure-Goose byte/math/UTF-8/JSON primitives;
  `url::` owns URL, IDNA, PSL, IP/CIDR, and SSRF.
- Security: `goose_core::ct_eq_bytes` lacks `ct_barrier`; always use
  `core::ct_eq_bytes` / `ct_eq_tag16/32/48` (`core/crypto/ct.goose`) for MACs
  and tags.

## Repository architecture and module map

- [`core.goose`](file:///core.goose) / [`wing_core.goose`](file:///wing_core.goose) (`wing_core`): `math`, `io`, `crypto`, `time`, `gcra`, `compress`, `opt`, `secret`, `ufcs`.
- [`core_base.goose`](file:///core_base.goose) / [`wing_base.goose`](file:///wing_base.goose) (`wing_core`): zero-global, zero-crypto subset (`core.io.{reactor,cursor,nest}`, `core.ufcs_base`, `goose_core`); `wing_base` is the thin dotted-import anchor (`import wing_base from "..."; import wing_base.{dns,tls,http2,wire,net,...};`).
- [`wing.goose`](file:///wing.goose) (`namespace wing;`): protocol stack.
  Exported namespaces use `wing_*` (`wing_core`, `wing_http`, `wing_net`,
  `wing_dns`, `wing_tls`, `wing_server`, `wing_client`, `wing_auth`,
  `wing_http2`, `wing_h1`, `wing_spar`, `wing_*_internal`); files alias locally
  (`namespace core = wing_core;`):
  - `rfc/`: wire constants/tables (`dns`, `grpc`, `h2`, `h3_quic`, `http`,
    `huffman`, `huffman_tables_internal`, `psl`, `tls`, `ws`).
  - `wire/`: Sans-IO framing (`h1`, `h1_exchange`, `h1_stream_transport`, `h2`,
    `h3`, `hpack`, `budget`), `WirePipeline`, `LayeredService`.
  - `http/`: `HeaderMap` (`HeaderBloomFilter.bits: u64[4]`), lexical/chunked
    scanners, cache validators, Range, Alt-Svc, SFV, Signatures (RFC 9421),
    Problem Details (RFC 9457), Content-Digest (RFC 9530).
  - `http2/`: RFC 9113 framing, RFC 7541 HPACK, RFC 9218 priority, stream FSM,
    Rapid Reset defense.
  - `quic/` & `http3/`: QUIC (RFC 9000), BBR/NewReno (RFC 9002), TLS-QUIC keys
    (RFC 9001), QPACK (RFC 9204), HTTP/3 (RFC 9114).
  - `tls/`: TLS 1.3 record/handshake/key schedule, X.509 ASN.1 DER verifier,
    ALPN, SNI, session tickets (RFC 8446).
  - `auth/`: JWT/JWS (RFC 7515/7519), JWKS, PKCE, DPoP, Digest, Basic
    (`auth/oauth_internal.goose`), ACME, device grant.
  - `security/`: CORS, CSRF, `CryptoJar`, cross-origin isolation, GCRA rate
    limiting, Privacy Pass (SSRF is in `url::`; decompression quotas are in
    `core/compress/`).
  - `dns/`: DNS wire codec (RFC 1035), HTTPS/SVCB Type 65 (RFC 9460), DoH, DoT,
    LRU cache.
  - `net/`, `client/`, `server/`, `proxy/`, `realtime/`, `grpc/`, `cookie/`,
    `fingerprint/`, `cli/`: L4 sockets (`io_uring`, `kqueue`, Winsock RIO,
    AF_XDP, DPDK), pools, `SoAConnTable`, reverse proxy, WebSocket (RFC 6455),
    WebTransport, SSE/pub-sub, gRPC, cookies (RFC 6265bis), and the `wing` CLI.
- Standalone roots: [`wing_base.goose`](file:///wing_base.goose),
  [`wing_core.goose`](file:///wing_core.goose), `core_base.goose`,
  `wing_h1.goose`, `wing_h1_crypto.goose`, `wing_auth.goose`, `wing_dns.goose`
  (zero-crypto/url), `wing_http2.goose`, `wing_tls.goose`, `wing_spar.goose`.
  Single-cell GCRA: `core/gcra.goose`; `parse_http1_request_line`: `wire/h1.goose`.

### Global-free import traps

- `import core;` pulls `g_sim` (`core/time/sim.goose`), `G_BROTLI_DICT_IDX`,
  `G_CTABLES`, and `url::` (`g_opaque_nonce_counter`).
- `import core.ufcs;` pulls `core.crypto` and `url`. `core::ByteBuilder` embeds
  `u8[>..]` (`core/io/cursor.goose`).
- Global-free modules (`spar/`, `wing_h1`) import `core_base` and `goose_core`
  (`spar/` must not import `url`).
- External consumers using `goose_core` import `wing_base` (+ dotted
  `wing_base.<subsys>`), `wing_core`, `core_base`, `wing_dns`, `wing_spar`,
  `wing_h1`, or `wing` (never `import core from "<wing>"`, which collides with
  `goose-core/core/`).

## Internal mechanism glossary

Non-RFC mechanisms use internal names; RFC terms stay standard
([`docs/architecture.md`](file:///docs/architecture.md)):

| Name | Meaning |
|---|---|
| `spar` | Minimal Sans-IO HTTP/1.1, HTTP/2, proxy slice (`spar/`) |
| `quill` | Zero-copy header record table (`spar/quill.goose`) |
| `tunnel` | Seeded simulation wire transport (`spar/tunnel.goose`) |
| `logbook` | Source-tag extractor (`goose-dev logbook`) and `docs/logbook/` index |
| `molt` | Quarantine and generation-drain slot lifecycle (`core/io/molt.goose`) |
| `nest` | Unified typed handle pool (`core/io/nest.goose`) |
| `airbrake` | Burst, Slowloris, and Rapid Reset limiter (`core/time/airbrake.goose`) |

## Canonical `core::`, `goose_core::`, `url::`, and UFCS primitives

Reuse shared primitives instead of re-implementing scanners, parsers, endian
codecs, math, or UTF-8/JSON helpers ([`core/README.md`](file:///core/README.md)):

- Buffers (`core/ufcs_base.goose`): `buf.try_push`, `try_append`, `try_set`,
  `compact_wire_buffer` (no silent drops).
- Text (`goose_core::` + UFCS): `is_tchar`, `is_lws`, `s.eq_ascii_fold`,
  `s.trim_lws`, `s.split_once_unquoted_byte(';')`, `s.find_unquoted_byte(';')`.
- Scans (`goose_core::`): `swar_find_ctl`, `fast_find_crlfcrlf`, `find_crlf`,
  `make_byte_tokenizer`, `index_of_byte`.
- Numbers & JSON (`goose_core::` + UFCS): `s.parse_u64_dec()`,
  `s.parse_u32_hex()`, `val.format_u64_dec(out)`, `read_json_string_into`,
  `decode_json_string_into` (no `u8[>..]` scratch).
- Math & endian (`goose_core::`): `add_sat_i64`, `sub_sat_i64`, `add_sat_u64`,
  `mul_sat_u64`, `add_checked_u64`, `read_be_u16/u24/u32/u64`, `read_le_*`,
  `write_be_*_at`; `core::ByteCursor` / `BitStreamReader` for binary framing.
- Crypto/wipe (`core::`): `ct_eq_bytes`, `ct_eq_tag16/32/48`,
  `secure_zeroize_16/32/48/64`, `secure_zeroize_slice`,
  `secure_zeroize_{u16,i32,u32,u64}_slice`, `secure_scrub_stack()` (128 KiB via
  `bignum::ct_scrub_stack`). No `secure_zeroize_24` exists.
- URLs & SSRF (`url::` + UFCS): `url::parse`, `url::normalize_http_target_uri`,
  `url::ssrf_check*`, `raw_query.get_query_param_fast`, `has_query_param_fast`.

## Goose language rules and compiler idioms

CI pins `aardappel/goose v2026.5` (`.github/actions/setup-goose/action.yml`).
Remote `laptop` runs `v2026.6-56-g5050acc1`; stick to `v2026.5`-compatible
syntax and flags.

### Data-stack memory model and size classes

- No heap allocator, GC, ref-counting, destructors, or lifetime annotations;
  memory lives on the call stack, static data, and compile-time data stacks.
- Fixed: scalars, `T[k]`, `T[..k]`, fixed structs (> 256 B pass by pointer),
  `T&`, `T[:]`, fixed enums.
- Variable (frozen at construction): `T[]`, `T[varint]`, `T[..]`, variable
  enums (`Shape..`). `u8[][>..]` is sequential only; keep `(T&)[>..]` for
  random access.
- Resizable (data stack): `T[>..]` (grow-only; refs stay valid across pushes)
  and `T[>..<]` (grow-shrink). Ordinary structs allow at most one resizable
  field, as the final field.
- `root struct`: multi-array containers (`SoAConnTable`, `slot_pool<T>`,
  `slice_pool<T>`) are local or global only, passed as `Pool&`.

### References, copies, arithmetic, and `checkfree fn`

- `T&` and nullable `T?` (narrowed via `if`/`guard`/`while`/`assert`) are
  transparent. Rebind with `.=`; compare identity with `.==` / `.!=`.
- Fixed values copy on `=` and `for x in xs`; use `for &x in xs` to mutate or
  keep slices past iteration. Non-fixed values bind by ref on `var b = a;`;
  write `copy(a)` to copy. Use `dst.copy_from(src)` (`copy_into` deprecated).
- No implicit cross-width promotion. Unsigned wraps; signed overflow aborts in
  `--debug`. `%` is Euclidean (`-7 % 3 == 2`). Narrow with `as` / `as!`.
- `checkfree fn` turns uneliminated bounds checks into compile errors; prove
  bounds with `guard` or `%`.
- Postfix extern syntax (`CONTRIBUTING.md`):
  `extern fn native_fast_find_crlfcrlf(s: const u8[:]) -> i64 = "wing_fast_find_crlfcrlf";`

### Verified `v2026.5` idioms

- Public modules use `namespace wing_<pkg>;` (or `*_internal;`); add file-local
  aliases (`namespace core = wing_core;`). No `import ... as`.
- No integer suffixes (`1u64`, `0xFFu32`) or `usize`/`isize`. `.len` and
  indexing use `i64`/`u64`. Cast hex `>= 0x8000000000000000` with `(x as! i64)`.
- Prefer `min(a, b)` / `max(a, b)` over ternary clamping. Callbacks are generic
  `F` (`fn(...)` types are compile-time only).
- Compare enums directly (`val == E.Variant`). In `const for <N, A> in
  fields<T>`, `A` binds to `T`; in `const for <N, V> in variants<E>`,
  `let v: E = default<V>();` builds the enum value.
- Caret `^k` (`len - k`) works only in slice bounds (`s[..^1]`, `s[^2..]`);
  single-element end indexing uses `s[s.len - 1]`.
- `slot_pool<T>` / `slice_pool<u8>`: `alloc_index`, `alloc_ref`, `alloc_with`,
  `free`, `free_ref`, `recycle_all`, `pool.items[idx]`, `trim()`.
- Transactional rollback (Rules 5 and 18): save `idx` and `out.len`, set
  `var committed = false; defer if !committed { idx = saved_idx; out.resize(saved_len); };`,
  then set `committed = true;` before returning `true`.
- `print(a, b)` concatenates without spaces; pass `" "` (`print("ok:", ok)`).

See [`.agents/AGENTS.md`](file:///.agents/AGENTS.md) for Part 2.
