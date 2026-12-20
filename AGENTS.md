# Agent rules and repository architecture (Part 1 of 2)

This file (`AGENTS.md`) and [`.agents/AGENTS.md`](file:///.agents/AGENTS.md)
form the `goose-wing` rulebook. Both load into `<user_rules>`; keep each under
10.8 KB (hard cap: 13.5 KB).

- **Part 1 (`AGENTS.md`)**: Module map, import traps, glossary, `core::`
  pointers, and Goose idioms.
- **Part 2 ([`.agents/AGENTS.md`](file:///.agents/AGENTS.md))**: CI,
  `laptop-run`, `goose-lit`, anti-shredding, Rules 1-19, logbook tags, RFC
  citations, and geometry.

## Repository architecture and module map

- [`core.goose`](file:///core.goose) (`namespace wing_core;`): primitives in
  `core/bytes`, `core/math`, `core/io`, `core/crypto`, `core/time`, `core/url`,
  `core/compress`, and single file `core/ufcs.goose`.
- [`wing.goose`](file:///wing.goose) (`namespace wing;`): networking, TLS, and
  protocol stack. Exported namespaces use a `wing_*` prefix (`wing_core`,
  `wing_http`, `wing_net`, `wing_dns`, `wing_tls`, `wing_server`, `wing_client`,
  `wing_auth`, `wing_http2`, `wing_h1`, `wing_spar`, `wing_*_internal`); files
  declare local aliases (`namespace core = wing_core;`):
  - `rfc/`: shared wire constants and tables (`dafsa`, `dns`, `grpc`, `h2`,
    `h3_quic`, `http`, `huffman`, `huffman_tables_internal`, `psl`, `tls`,
    `ws`).
  - `wire/`: Sans-IO framing (`h1`, `h1_exchange`, `h1_stream_transport`, `h2`,
    `h3`, `hpack`, `budget`), `WirePipeline` masks (`wire/pipeline.goose`), and
    `LayeredService` combinators (`wire/service.goose`, `wire/compose.goose`).
  - `http/`: `HeaderMap` with 256-bit `HeaderBloomFilter.bits: u64[4]`
    SipHash-1-3 filter (`http/headers.goose`), lexical/chunked scanners
    (`http/headers/lexical.goose`, `chunked.goose`, `chunked_fsm.goose`), cache
    and ETag validators (`http/cache/validators.goose`), Range, Alt-Svc, SFV,
    HTTP Message Signatures (RFC 9421, `http/signatures.goose`), Problem Details
    (RFC 9457), Content-Digest (RFC 9530).
  - `http2/`: RFC 9113 framing, RFC 7541 HPACK, RFC 9218 priority, stream FSM,
    Rapid Reset defense.
  - `quic/` & `http3/`: QUIC (RFC 9000), BBR/NewReno congestion (RFC 9002),
    TLS-QUIC keys (RFC 9001), QPACK (RFC 9204), HTTP/3 (RFC 9114).
  - `tls/`: TLS 1.3 record layer, key schedule, handshake FSM, X.509 ASN.1 DER
    verifier, ALPN, SNI, session tickets (RFC 8446).
  - `auth/`: JWT/JWS (RFC 7515/7519), JWKS (RFC 7517), PKCE (RFC 7636), DPoP
    (RFC 9449), Digest (RFC 7616), Basic checks (`auth/oauth_internal.goose`,
    RFC 7617), ACME, device grant.
  - `security/`: CORS, CSRF, `CryptoJar`, cross-origin isolation, SSRF IP/CIDR
    classifier, GCRA rate limiting, Privacy Pass. (Decompression bomb quotas
    live in `core/compress/`.)
  - `dns/`: DNS wire codec (RFC 1035), HTTPS/SVCB Type 65 (RFC 9460), DoH (RFC
    8484), DoT, LRU cache (RFC 5861).
  - `net/`, `client/`, `server/`, `proxy/`, `realtime/`, `grpc/`, `cookie/`,
    `fingerprint/`: L4 sockets (`io_uring`, `kqueue`, Winsock RIO, AF_XDP,
    DPDK), pools, `root struct SoAConnTable` (`server/soa_timer.goose`), reverse
    proxy, WebSocket (`realtime/websocket.goose`, RFC 6455), WebTransport
    (`realtime/webtransport.goose`), SSE/pub-sub, gRPC framing, cookies (RFC
    6265bis).
- Standalone entrypoints outside `wing.goose`:
  [`wing_h1.goose`](file:///wing_h1.goose) (`h1/*`, `namespace wing_h1;`),
  `wing_auth.goose`, `wing_dns.goose`, `wing_http2.goose`, `wing_tls.goose`;
  `spar/` (`namespace wing_spar;`, minimal Sans-IO vertical slice).
- Crypto in `core/crypto/*` and `tls/pq_*` delegates to
  `SorinS/goose-crypto@v0.9.9` (`bignum::*`); root files importing `wing` or
  `core` declare `import crypto from "SorinS/goose-crypto@v0.9.9";`.

### Global-free import traps

- `import core;` pulls mutable globals `g_sim` (`core/time/sim.goose:23`),
  `g_opaque_nonce_counter` (`core/url/types.goose:126`), `G_BROTLI_DICT_IDX`
  (`core/compress/brotli.goose:1401`), and `G_CTABLES`
  (`core/compress/zstd.goose:3072`).
- `import core.ufcs;` pulls `core.crypto` (`SorinS/goose-crypto@v0.9.9`) and
  `core.url` (`core/ufcs.goose:13,15`).
- `core::ByteBuilder` contains `u8[>..]` (`core/io/cursor.goose:343`).
- Global-free modules (e.g. `spar/`) use granular `core.bytes.*`,
  `core.math.*`, `core.io.cursor` imports.

## Internal mechanism glossary

Non-RFC mechanisms use internal names; RFC terms stay standard
([`docs/architecture.md`](file:///docs/architecture.md)):

| Name | Meaning |
|---|---|
| `spar` | Minimal Sans-IO HTTP/1.1, HTTP/2, proxy slice (`spar/`) |
| `quill` | Zero-copy header record table (`spar/quill.goose`) |
| `tunnel` | Planned seeded sim wire transport for `spar` tests |
| `logbook` | Source-tag extractor and generated `docs/logbook/` index |
| `molt` | Quarantine and generation-drain slot lifecycle |
| `nest` | Planned unified typed pool replacing `g_*` freelists |
| `airbrake` | Planned burst, Slowloris, and Rapid Reset limiter |

## Canonical `core` and UFCS primitives

Reuse `core` instead of re-implementing scanners, parsers, endian codecs, math,
or UTF-8/JSON helpers ([`core/README.md`](file:///core/README.md)):

| Module | Contents |
|---|---|
| `core/bytes/{case,trim}.goose` | Char classes, ASCII fold, OWS/byte trim |
| `core/bytes/{search,split}.goose` | SWAR/CRLF scan, split, tokenizer |
| `core/bytes/{parse,format}.goose` | Overflow-checked dec/hex parse and format |
| `core/bytes/{utf8,json}.goose` | UTF-8 DFA, bounded JSON string codecs |
| `core/math/{arithmetic,bits}.goose` | Saturating/checked math, BE/LE codecs |
| `core/crypto/{ct,csprng,base64}.goose` | Constant-time ops, wipe, CSPRNG, b64 |
| `core/io/{cursor,ring,pipe,cork,page_ring,spsc_ring}.goose` | Cursors, rings |
| `core/url/{parser,query,origin,types}.goose` | URL parse, target norm, query |
| `core/ufcs.goose` | UFCS bridges on slices, buffers, and integers |

Top footgun helpers:

- Buffers: `buf.try_push`, `try_append`, `try_set`, `compact_wire_buffer`
  (no silent drops).
- Text: `core::is_tchar`, `is_lws`, `s.eq_ascii_fold`, `s.trim_lws`,
  `s.split_once_unquoted_byte(';')`, `s.find_unquoted_byte(';')`.
- Scans: `core::swar_find_ctl`, `fast_find_crlfcrlf`, `find_crlf`,
  `make_byte_tokenizer`.
- Numbers & JSON: `s.parse_u64_dec()`, `s.parse_u32_hex()`,
  `val.format_u64_dec(out)`, `core::read_json_string_into`,
  `decode_json_string_into` (no `u8[>..]` scratch).
- Math: `core::add_sat_i64`, `sub_sat_i64`, `add_sat_u64`, `mul_sat_u64`,
  `add_checked_u64` (avoids signed aborts and `ovf_ops`).
- Endian: `core::read_be_u16/u24/u32/u64`, `read_le_*`, `write_be_*_at`;
  `core::ByteCursor` / `BitStreamReader` for length-prefixed binary.
- Crypto/wipe: `core::ct_eq_bytes`, `ct_eq_tag16/32/48`,
  `secure_zeroize_16/32/48/64`, `secure_zeroize_slice`,
  `secure_zeroize_{u16,i32,u32,u64}_slice`, `secure_scrub_stack()` (128 KiB via
  `bignum::ct_scrub_stack`). No `secure_zeroize_24` exists.
- URLs: `core::parse_url`, `normalize_http_target_uri`,
  `raw_query.get_query_param_fast`, `has_query_param_fast`.

## Goose language rules and compiler idioms

CI pins `aardappel/goose v2026.5` (`.github/actions/setup-goose/action.yml`).
Remote `laptop` runs `v2026.6-56-g5050acc1`; stick to `v2026.5`-compatible
syntax and flags.

### Data-stack memory model and size classes

- No heap allocator, GC, ref-counting, destructors, or lifetime annotations;
  memory lives on the call stack, static data, and compile-time data stacks.
- Fixed: scalars, `T[k]`, `T[..k]`, fixed structs, `T&`, `T[:]`, fixed enums.
  Fixed structs > 256 bytes pass by pointer (`v2026.5`).
- Variable (frozen at construction): `T[]`, `T[varint]`, `T[..]`, variable
  enums (`Shape..`). `u8[][>..]` is sequential only; keep `(T&)[>..]` for
  random access.
- Resizable (data stack): `T[>..]` (grow-only; refs stay valid across pushes)
  and `T[>..<]` (grow-shrink). Ordinary structs allow at most one resizable
  field, as the final field.
- `root struct`: containers with multiple growing arrays
  (`server/soa_timer.goose`, `slot_pool<T>`, `slice_pool<T>`) are local or
  global only, passed as `Pool&`.

### References, copies, arithmetic, and `checkfree fn`

- References (`T&`) and nullable references (`T?`, narrowed via
  `if`/`guard`/`while`/`assert`) are transparent. Bind/rebind with `.=` to
  mutate in place; compare identity with `.==` / `.!=`.
- Fixed values copy on `=` and `for x in xs`; use `for &x in xs` to mutate or
  keep slices past the iteration. Non-fixed values bind by ref on `var b = a;`;
  write `copy(a)` for a copy. Use `dst.copy_from(src)` (`copy_into` is
  deprecated in `v2026.5`).
- No implicit cross-width promotion. Unsigned wraps; signed overflow aborts in
  `--debug`. `%` is Euclidean (`-7 % 3 == 2`). Narrow with `as` / `as!`.
- `checkfree fn` turns uneliminated bounds checks into compile errors
  (`goose check --stats` / `--bce-lines`); prove bounds with `guard` or `%`.
- Postfix extern syntax (`CONTRIBUTING.md:138`):
  ```goose
  extern fn native_fast_find_crlfcrlf(s: const u8[:]) -> i64 = "wing_fast_find_crlfcrlf";
  ```

### Verified `v2026.5` idioms

- Namespaces: public modules use `namespace wing_<pkg>;` (or `*_internal;`);
  add file-local aliases (`namespace core = wing_core;`). No `import ... as`.
- No integer suffixes (`1u64`, `0xFFu32`) or `usize`/`isize`. `.len` and
  indexing use `i64`/`u64`. Cast hex literals `>= 0x8000000000000000` with
  `(lit as! i64)` for `i64`.
- Prefer built-in `min(a, b)` and `max(a, b)` over ternary clamping.
- Callbacks are generic `F` (`fn(...)` types are compile-time only):
  ```goose
  fn with_pool_slot<T, F>(pool: slot_pool<T>&, init_val: T) -> bool {
      let idx = pool.alloc_index(init_val);
      defer pool.free(idx);
      F(pool.items[idx]);
      return true;
  }
  ```
- Compare enums directly (`val == E.Variant`). In `const for <N, A> in
  fields<T>`, `A` binds to `T`; in `const for <N, V> in variants<E>`,
  `let v: E = default<V>();` builds the enum value.
- Caret `^k` (`len - k`) works only in slice bounds (`s[..^1]`, `s[^2..]`);
  single-element end indexing uses `s[s.len - 1]`.
- `slot_pool<T>` / `slice_pool<u8>`: `alloc_index`, `alloc_ref`, `alloc_with`,
  `free`, `free_ref`, `recycle_all`, `pool.items[idx]`, `trim()`.
- Transactional rollback (Rules 5 and 18):
  ```goose
  let saved_idx = idx;
  let saved_len = out.len;
  var committed = false;
  defer if !committed { idx = saved_idx; out.resize(saved_len); };
  committed = true;
  return true;
  ```
- `print(a, b)` concatenates without spaces; pass `" "` (`print("ok:", ok)`).

See [`.agents/AGENTS.md`](file:///.agents/AGENTS.md) for Part 2.
