# Wing logbook: module maps

Generated from module-top `// ===` diagrams by
`scripts/gen_encyclopedia_docs.py`. Do not edit manually.

## client/session/h1_h2_internal.goose

Source: [client/session/h1_h2_internal.goose:43](../../client/session/h1_h2_internal.goose#L43)

```text
=========================================================================
client/session/h1_h2_internal.goose - Pooled H1/H2 Hop & Batch Mux Engine
-------------------------------------------------------------------------

  dispatch_pooled_h1_hop              dispatch_pooled_h2_hop
    |                                   |  (hpack_idx < MAX_POOLED_HPACK_SLOTS)
    +-> keep-alive/101/rx_buf=0         +-> encode_h2_headers_block
          |                                   | (RFC 7541 size handshake)
          v                                   v
    pool.release / defer close          recv_h2_response_loop_with_state
                                              |
  execute_h2_batch -> H2MuxBatchState         +-> g_h2_mux_*[>..] sidecars
    |                                         |   - local/peer max frame
    +-> mux_drain_rx_frames                   |   - pending_conn_wu batch
    |     +-> cont_stream_id lock (64 KiB)    |   - residual frame queue
    |     +-> conn WU credited first          |     (5 MiB/slot, 32 MiB)
    |     +-> GOAWAY -> Retryable             |
    |     +-> discard HPACK on closed sid     +-> rx_accum > rx_buf.cap
    +-> mux_queue_sending_bodies (<=65520 B)      -> demux to sidecar
    +-> next_h2_stream_id -> 0x80000001

=========================================================================
```

## cookie/canonical.goose

Source: [cookie/canonical.goose:5](../../cookie/canonical.goose#L5)

```text
============================================================================
Canonical Cookie Model & Delta Jar (cookie/canonical.goose, RFC 6265bis)
----------------------------------------------------------------------------
  CanonicalCookie (name/value/domain/path/timestamps/SameSite/CHIPS flags)
    -> builder helpers (with_*) -> matches_domain / matches_path / format
  ServerCookieDeltaJar -> add_original / add / remove -> flush_deltas

Usage:
  var c = cookie::new_canonical_cookie("sid", "abc");
  let _ = c.with_domain("example.com").with_secure(true);
============================================================================
```

## cookie/constants.goose

Source: [cookie/constants.goose:5](../../cookie/constants.goose#L5)

```text
============================================================================
Cookie Enumerations & Attribute Parsers (cookie/constants.goose)
----------------------------------------------------------------------------
  SameSite / Priority / SourceScheme / DeleteCause
    -> parse_same_site / parse_priority / same_site_to_string

Usage:
  let mode = cookie::parse_same_site("Lax");
  let prio = cookie::parse_priority("High");
============================================================================
```

## cookie/engine.goose

Source: [cookie/engine.goose:6](../../cookie/engine.goose#L6)

```text
============================================================================
In-Memory Cookie Jar Engine (cookie/engine.goose, RFC 6265bis, CHIPS)
----------------------------------------------------------------------------
  CanonicalCookieJar.cookies[>..]
    -> set_cookie_header / set_canonical_cookie -> domain/global/CHIPS GC
    -> get_canonical_cookies_for_request (longest path, earliest creation)
    -> build_cookie_header / encode_cookie_header_to_map

Usage:
  var jar = cookie::CanonicalCookieJar { .. };
  let _ = jar.set_cookie_header("https://example.com/", "a=1; Secure", now_us);
============================================================================
```

## cookie/limits.goose

Source: [cookie/limits.goose:6](../../cookie/limits.goose#L6)

```text
============================================================================
Internal Cookie Limits & Syntax Validators (cookie/limits.goose)
----------------------------------------------------------------------------
  Quotas/windows: 400d Max-Age, 4096 B name+val, 180/150 domain, 3300 global
  Validators: has_prohibited_ctl / is_cookie_octet / is_valid_cookie_{name,val,pair}
              is_valid_domain_attr / normalize_match_domain / remove_ordered_at

Usage:
  let ok = cookie_internal::is_valid_cookie_pair(name, val);
============================================================================
```

## cookie/parser.goose

Source: [cookie/parser.goose:5](../../cookie/parser.goose#L5)

```text
============================================================================
Set-Cookie & Cookie Header Parser (cookie/parser.goose, RFC 6265bis §5.5)
----------------------------------------------------------------------------
  Set-Cookie header -> parse_canonical_set_cookie -> (CanonicalCookie, DeleteCause, ok)
  Cookie header     -> next_span -> zero-copy (span_name, span_value)
  Date / URL / %xx  -> parse_date_us / parse_canonical_cookie_url / {de,en}code_percent

Usage:
  let c, cause, ok = cookie::parse_canonical_set_cookie(hdr, "example.com", "/", now_us);
============================================================================
```

## cookie/policy.goose

Source: [cookie/policy.goose:6](../../cookie/policy.goose#L6)

```text
============================================================================
Cookie Security & SameSite Policy (cookie/policy.goose, RFC 6265bis)
----------------------------------------------------------------------------
  validate_security (__Secure-/__Host-/__Http-/Secure)
  is_schemeful_same_site / is_sendable_for_samesite / can_set_for_context
  site_for_cookies_from_url -> compute_site_for_cookies_with_ancestors

Usage:
  let ok = cookie::validate_security(c, cookie::SourceOptions { .. });
============================================================================
```

## cookie/psl.goose

Source: [cookie/psl.goose:5](../../cookie/psl.goose#L5)

```text
============================================================================
Public Suffix List & Domain/Path Matching (cookie/psl.goose, RFC 6265 §5.1)
----------------------------------------------------------------------------
  PslDatabase (DAFSA + dynamic PslRule[..64])
    -> normalize_domain -> find_public_suffix / extract_etld_plus_one
    -> domain_match / compute_default_path / path_match

Usage:
  var etld: u8[..256] = [];
  cookie::extract_etld_plus_one("app.example.com", etld);
============================================================================
```

## cookie/store.goose

Source: [cookie/store.goose:6](../../cookie/store.goose#L6)

```text
============================================================================
Cookie Persistence & Batch Writer (cookie/store.goose, RFC 6265bis §5.4)
----------------------------------------------------------------------------
  WriteBackBatcher.ops[..256] -> queue_{insert,delete} -> SQLite v24 SQL
  Serialization: {export,import}_netscape / {export,import}_json
  Request header: parse_server_cookie_header / get_server_cookie

Usage:
  var out: u8[..4096] = [];
  let ok = cookie::export_netscape(jar, out);
============================================================================
```

## core/compress/deflate.goose

Source: [core/compress/deflate.goose:6](../../core/compress/deflate.goose#L6)

```text
============================================================================
 Inflate: BitReader -> [BFINAL(1) | BTYPE(2)]
   00 stored  -> align, check LEN == ~NLEN, copy raw bytes
   01 fixed   -> FIXED_{LIT,DIST}_DEC_TABLE -> decode_block_codes
   10 dynamic -> code-len tree (19) -> lit/dist lens (<=320) -> fast/slow
   Fast path: 9-bit table lookup while src_rem >= 16 B and out_room >= 260 B
 Deflate: level 0 stored | level 1 fast SIMD/single-pass | 2..9 LZ77 + Huff
   Chunks capped at 16 MiB (`DEFLATE_MAX_LZ77_BLOCK_BYTES`) with 32 KiB window
============================================================================
```

## core/compress/stream.goose

Source: [core/compress/stream.goose:6](../../core/compress/stream.goose#L6)

```text
============================================================================
 ZStreamCompressor:   chunk -> header (Zlib/Gzip) -> codec -> flush/trailer
 ZStreamDecompressor: chunk -> in_buf (<= in_cap) -> parse_stream_header
   -> codec step (Zstd | Brotli | Deflate) -> validate_zstream_trailer
   -> optional multi-member Gzip resume (<= 1024 consecutive empty members)
 Auto-detect magic:   Zstd 0xFD2FB528 | Gzip 1F 8B | Zlib (cm=8, %31==0)
============================================================================
```

## core/crypto/blake3.goose

Source: [core/crypto/blake3.goose:7](../../core/crypto/blake3.goose#L7)

```text
============================================================================
 Input bytes -> 64 B blocks -> 1024 B chunks -> binary Merkle parent merges
 - Unkeyed hash: IV, flags = 0
 - Keyed MAC:    key_words, flags |= KEYED_HASH (16)
 - Derive key:   phase 1 hashes context with DERIVE_KEY_CONTEXT (32) into
                 ctx_key; phase 2 hashes IKM with DERIVE_KEY_MATERIAL (64)
 - Domain bits:  CHUNK_START (1), CHUNK_END (2), PARENT (4), ROOT (8)
============================================================================
```

## core/io/molt.goose

Source: [core/io/molt.goose:4](../../core/io/molt.goose#L4)

```text
============================================================================
Molt Quarantine & In-Flight Operation Gate (core/io/molt.goose)
----------------------------------------------------------------------------
  Free --(molt_arm)--> Live --(molt_begin_drain, pending > 0)--> Draining
   ^                    |                                           |
   |          (drain, pending == 0)                   (last finish_op / bit)
   |                    v                                           v
   `--(molt_reclaim)-- Ready <--------------------------------------'
        (gen = next)

Invariant(molt-quarantine):
  * `generation` stays non-zero across all states (wraps U64_MAX -> 1, U16_MAX -> 1)
    and advances on reclaim so stale handles and late CQEs fail even while Free.
  * New ops and op bits are accepted only while Live; Draining rejects admission
    immediately and waits until both `inflight_ops == 0` and `ops_mask == 0`.
  * `ops_mask` packs mutually exclusive backend flags (RIO rx_inflight / io_uring
    rx_armed share bit 0) plus NOTIF, PBUF, ACCEPT, POLL, CONNECT, and TLS into 1 byte.

Usage:
  var m = core::MoltSlot { .. };
  let gen, ok = core::molt_arm(m);
  let _ = core::molt_begin_op(m); let _ = core::molt_begin_drain(m);
  let _ = core::molt_finish_op(m); let _ = core::molt_reclaim(m);

Non-goals: slot storage, locks, destructors, global counters, crypto imports.
============================================================================
```

## core/io/nest.goose

Source: [core/io/nest.goose:4](../../core/io/nest.goose#L4)

```text
============================================================================
Nest O(1) Intrusive Generational Pool (core/io/nest.goose)
----------------------------------------------------------------------------
  NestSlot<T>[:] + NestFreeState (lazy hw_mark / O(1) free_head stack)
    -> nest_acquire / nest_arena_acquire -> NestHandle(slot_idx, generation)
    -> nest_lookup / nest_begin_op{,_bit} / nest_begin_drain
    -> nest_finish_op{,_bit} -> nest_reclaim{,_with<T, F>} -> free_head
    -> nest_release{,_with<T, F>} (1-step Live -> Free when inflight == 0 && mask == 0)
    -> nest_arena_trim (drop trailing Free slots, preserve next_gen, rebuild free_head)

  NestFifo intrusive queue sharing `next_idx`:
    -> nest_fifo_push / nest_fifo_pop / nest_fifo_unlink / nest_fifo_unlink_if<T, F>

  next_idx dual use (disjoint by phase):
    Free  -> singly-linked intrusive freelist rooted at NestFreeState.free_head
    Live/Draining/Ready -> -1 (detached), -2 (FIFO tail), >= 0 (FIFO next node)

Invariant(nest-aba-safety):
  * Every handle op verifies `h.generation != 0`, bounds on `h.slot_idx`, and
    `slot.molt.generation == h.generation` before touching slot state.
  * Reclaim runs `molt_reclaim` (advancing `slot.molt.generation`) and rejects
    slots whose `next_idx != -1` (including queued FIFO tails marked `-2`),
    then runs `F(&slot.value)` or `default<T>()` before pushing onto `free_head`.

Usage:
  var slots = [core::NestSlot<i64> { .. }; 16];
  var fs = core::NestFreeState { .. };
  let h, ok = core::nest_acquire(slots[..], fs, 42);
  let _ = core::nest_begin_drain(slots[..], h); let _ = core::nest_reclaim(slots[..], fs, h);

Non-goals: locking, crypto imports, global `root struct` instances.
============================================================================
```

## core/url/nfc.goose

Source: [core/url/nfc.goose:6](../../core/url/nfc.goose#L6)

```text
============================================================================
 Embedded Unicode data tables (lines 24..795; sorted for binary search):
   UTS46_MULTI_MAPS (17), UNICODE_CCC_TABLE (922), UNICODE_NFD_TABLE (2061),
   UNICODE_NFC_TABLE (941), plus algorithmic Hangul constants (0xAC00..0xD7A3)
 Pipeline (lines 797..974):
   cps -> push_nfd_iterative (stack 16, cap 64 steps) -> canonical_order_nfd
       -> binary-search/Hangul composition -> out (u32[..256])
============================================================================
```

## core/url/psl_dafsa.goose

Source: [core/url/psl_dafsa.goose:7](../../core/url/psl_dafsa.goose#L7)

```text
============================================================================
 Generated table data: `PSL_DAFSA_GRAPH: u8[57142]` (lines 36..3615) holds
 the compiled Mozilla PSL graph; do not hand-edit byte rows.
 Interpreter (lines 3617..3872): `dafsa_lookup_string` walks offset/terminal
 opcodes; `dafsa_find_public_suffix` applies exact, wildcard, and `!` rules.
============================================================================
```

## dns/cache.goose

Source: [dns/cache.goose:6](../../dns/cache.goose#L6)

```text
============================================================================
DNS Cache with TTL, Negative Caching, and SWR (dns/cache.goose)
----------------------------------------------------------------------------
  Cache.entries[..128] + intrusive doubly-linked LRU (lru_head <-> lru_tail)
    -> insert: invalidate conflicts -> find/alloc/evict slot -> place at tail
    -> lookup: scan/match (domain, qtype) -> Fresh / Stale / Expired

Usage:
  var cache = dns::Cache { .. };
  cache.insert(entry);
  let hit, status = cache.lookup("example.com", rfc::DNS_QTYPE_A, now_sec);
============================================================================
```

## dns/doh.goose

Source: [dns/doh.goose:6](../../dns/doh.goose#L6)

```text
============================================================================
DNS over HTTPS Wire Helpers (dns/doh.goose, RFC 8484)
----------------------------------------------------------------------------
  POST: build_query -> application/dns-message body in `out`
  GET:  build_query -> Base64URL encode -> "<server_url>?dns=<b64url>"

Usage:
  var body: u8[..512] = [];
  let ok = dns::build_doh_post_body("example.com", rfc::DNS_QTYPE_A, 1, body);
============================================================================
```

## dns/dot.goose

Source: [dns/dot.goose:7](../../dns/dot.goose#L7)

```text
============================================================================
DNS over TLS Wire Framing & Stream Exchange (dns/dot.goose, RFC 7858)
----------------------------------------------------------------------------
  [u16 BE len][DNS message] <-> encode_dot_frame / decode_dot_frame
  dot_exchange_stream<Io>: build_dot_query -> send -> recv frame -> parse

Usage:
  var frame: u8[..514] = [];
  let ok = dns::build_dot_query("example.com", rfc::DNS_QTYPE_A, 1, frame);
============================================================================
```

## dns/internal.goose

Source: [dns/internal.goose:5](../../dns/internal.goose#L5)

```text
============================================================================
DNS Internal Wire, SVCB & LRU Mechanics (dns/internal.goose)
----------------------------------------------------------------------------
  Wire:   strip_trailing_dot / is_valid_wire_domain / encode_clean_name
          decode_name_with_budget (<=127 hops) / serialize_{header,question}
          parse_{questions,answers,trailing_sections} / skip_*
  SVCB:   parse_https_svc_params_status (ascending SvcParamKey + mandatory)
  Cache:  find_cache_slot / detach_lru / place_entry_at_tail / init_slot

Usage:
  let clean = dns_internal::strip_trailing_dot("example.com.");
  let ok = dns_internal::is_valid_wire_domain(clean);
============================================================================
```

## dns/svcb.goose

Source: [dns/svcb.goose:6](../../dns/svcb.goose#L6)

```text
============================================================================
RFC 9460 HTTPS/SVCB Resource Records (dns/svcb.goose, Type 65)
----------------------------------------------------------------------------
  rdata -> [u16 key][u16 len][value]* (strictly ascending SvcParamKey)
    -> parse_mandatory_svc_param / parse_https_svc_params -> HttpsRecord

Usage:
  var rec = dns::HttpsRecord { .. };
  let ok = rec.parse_https_svc_params(rdata);
============================================================================
```

## dns/wire.goose

Source: [dns/wire.goose:6](../../dns/wire.goose#L6)

```text
============================================================================
RFC 1035 DNS Wire Codec (dns/wire.goose)
----------------------------------------------------------------------------
  [12 B header][questions][answers][authority][additional / EDNS0 OPT]
    -> encode_name / decode_name / build_query{,_edns} / parse_response

Usage:
  var q: u8[..512] = [];
  let ok = dns::build_query("example.com", rfc::DNS_QTYPE_A, 0x1234, q);
============================================================================
```

## grpc/server_dispatch_internal.goose

Source: [grpc/server_dispatch_internal.goose:46](../../grpc/server_dispatch_internal.goose#L46)

```text
=========================================================================
grpc/server_dispatch_internal.goose - gRPC / Connect / gRPC-Web Dispatch
-------------------------------------------------------------------------

  serve_transport_{fn,stage}
    +-> 24 B H2 preface -> serve_h2_mux_transport_{fn,stage}
    |     |
    |     +-> drain_h2_mux_frames -> process_one_mux_frame
    |     |     +-> await_cont lock (cont_buf <= 64 KiB)
    |     |     +-> HEADERS -> odd sid & !goaway_sent & <= 16 streams
    |     |     +-> DATA    -> refund pending_conn_wu on drop/overflow
    |     |     +-> CTRL    -> SETTINGS / PING / WINDOW_UPDATE / GOAWAY
    |     +-> step_ready_mux_streams_{fn,stage}
    |     |     +-> deadline check -> bidi (64-msg budget) / unary
    |     +-> flush_mux_outbound_streams (DATA <= 16384 B)
    |
    +-> H1 request -> serve_web_http1_transport_{fn,stage}
          (legacy GET /shutdown gated by server.allow_shutdown_route)

  GrpcH2MuxState owns per-conn slabs (rx_slabs, tx_slabs, 32 KiB each,
  GRPC_H2_MAX_CONN_RX_BYTES = 16 MiB) with zero global mutable state.

=========================================================================
```

## http/contract.goose

Source: [http/contract.goose:6](../../http/contract.goose#L6)

```text
=========================================================================
Endpoint Contract Flow (shared across http, server, and client)

  endpoint / query_endpoint / body_endpoint
    -> EndpointSpec<Params, Query, ReqBody, ResBody>
         +-> server/app.goose: handle_{empty,json,query}, {empty,query,json}_route
         +-> client/contract.goose: build_contract_request, call_{endpoint,get,query,body}
=========================================================================
```

## http/headers.goose

Source: [http/headers.goose:8](../../http/headers.goose#L8)

```text
=== HTTP header storage and overflow layout ===

  HeaderMap (value; caller-owned)                OverflowArena (root; per-connection)
  +--------------------------------------+       +-------------------------------------+
  | raw_buf: u8[..8192]                  |       | spill_raw: u8[>..]                  |
  |   name/value bytes for STACK entries |       |   name/value bytes for ARENA        |
  | entries: HeaderEntry[..128]          |       |   entries                           |
  |   reserved selects raw_buf/spill_raw |       | spill_entries: HeaderEntry[>..]     |
  |   next_idx chains duplicate names    |       |   reserved = HEADER_SRC_ARENA       |
  | inline_slots[64] -> first entry index|       | spill_url: u8[>..] (URL parse)      |
  |   0xFF = absent; chain heads         |       +-------------------------------------+
  | header_contains_comma[] mirrors flags|                        ^
  | bloom: negative pre-filter           |                        |
  +--------------------------------------+                        |
      | STACK offsets index raw_buf                              |
      +-- ARENA entries (in entries or spill_entries) -----------+

Ownership and lifetime: no heap. HeaderMap and OverflowArena are values
whose capacities persist across keep-alive resets. ARENA offsets always
index arena.spill_raw even when the HeaderEntry sits in map.entries, so pass
the matching arena to spill-aware accessors and keep it alive while any view
is used. reset_for_keep_alive clears entries and zeroizes raw_buf;
reset_overflow_arena zeroizes spill_raw and spill_url before clearing.

===
```

## http2/connection.goose

Source: [http2/connection.goose:6](../../http2/connection.goose#L6)

```text
============================================================================
HTTP/2 Connection & RFC 9218 Scheduler (http2/connection.goose)
----------------------------------------------------------------------------
  Connection (streams, flow-control windows, TokenBucket flood defenses)
    -> on_ingress_frame_header / on_data_frame_received / apply_*
    -> enqueue_stream_send_bytes -> schedule_next_write (urgency 0..7)

Usage:
  var conn = http2::new_h2_connection(now_ms, 8192, false);
  let err = conn.on_ingress_frame_header(hdr, now_ms);
============================================================================
```

## http2/frames.goose

Source: [http2/frames.goose:8](../../http2/frames.goose#L8)

```text
============================================================================
HTTP/2 Extension Frames (http2/frames.goose, RFC 8336, RFC 7838)
----------------------------------------------------------------------------
  ORIGIN (0x0C, stream 0): [u16 len][ASCII origin]*
  ALTSVC (0x0A):           [u16 origin_len][origin][alt-svc field value]

Usage:
  let frame, err = http2::parse_altsvc_frame(payload, stream_id);
============================================================================
```

## http2/frames_internal.goose

Source: [http2/frames_internal.goose:5](../../http2/frames_internal.goose#L5)

```text
============================================================================
Internal HTTP/2 Frame Codecs & Checks (http2/frames_internal.goose)
----------------------------------------------------------------------------
  BE readers: h2_read_be_{u16,u24,u32}
  ORIGIN:     decode_origin_slice / is_valid_h2_origin_entry / {sum,encode}_origin*
  ALTSVC:     calc_altsvc_payload_len / encode_altsvc_payload
  Framing:    validate_frame_type_length

Usage:
  let len = h2_internal::h2_read_be_u24(buf);
============================================================================
```

## http2/framing.goose

Source: [http2/framing.goose:6](../../http2/framing.goose#L6)

```text
============================================================================
HTTP/2 9-Byte Framing & Priority (http2/framing.goose, RFC 9113, RFC 9218)
----------------------------------------------------------------------------
  [24-bit len][u8 type][u8 flags][R:1 | 31-bit stream_id]
    -> parse_frame_header / encode_frame_header{,_to} / validate_*
    -> extract_{padded,headers}_frame_payload / {parse,encode}_priority_update_payload

Usage:
  let hdr, err = http2::parse_frame_header(wire_buf, 16384);
============================================================================
```

## http2/hpack.goose

Source: [http2/hpack.goose:23](../../http2/hpack.goose#L23)

```text
=========================================================================
http2/hpack.goose - HPACK Codec, Dynamic Table & Slot Pool (RFC 7541)
-------------------------------------------------------------------------

  DynamicTable (FIFO ring, 2048 entries, 65536 B arena)
    entries[head] (oldest) ... entries[(head+count-1) & 2047] (newest)
    arena:   [... compact_hpack_arena shifts left: dst_off < src_off ...]
    hash:    HpackHashTable { slots: u16[256], generations: u8[256] }
             lookup checks entry_ref, dist < count, !never_index, ct_eq
    gen:     u8 skips 0, wraps 255 -> 1 (hpack_internal.goose)

  decode_hpack_to_map_impl
    +-> decode_hpack_to_map_loop (<=16 size updates at block start only)
    |     +-> insert_header mutates dt (kept synced on stream PROTOCOL_ERROR)
    |     +-> cookie join sets HEADER_FLAG_SENSITIVE + secure_zeroize
    +-> defer restores dt on COMPRESSION_ERROR/ENHANCE_YOUR_CALM and clears
        out_pseudo/out_headers/out_arena on every error exit

  encode_hpack_field
    +-> NeverIndexed disables Huffman (eff_huffman = false)

  g_hpack_slots (grow-only core::NestSlot<PooledHpackState>[>..], cap 4096)
    +-> g_hpack_free (core::NestFreeState O(1) freelist & generation counter)

Usage:
  var dt = http2::new_dynamic_table(4096);
  let err = http2::decode_hpack_to_map(dt, block, pseudo, headers);
=========================================================================
```

## http2/hpack_internal.goose

Source: [http2/hpack_internal.goose:5](../../http2/hpack_internal.goose#L5)

```text
============================================================================
Internal HPACK Table & Field Validators (http2/hpack_internal.goose)
----------------------------------------------------------------------------
  Table:     compute_hpack_hash_slot / next_hpack_generation / pack_header_into_arena
             compact_hpack_arena / evict_oldest_entry / hpack_hash_lookup / find_*
  Decode:    decode_hpack_field_step_{impl,with_scratch} / join_existing_cookie_impl
  Validate:  validate_{h2_field_*,pseudo_*,regular_header_slices} / is_{forbidden,valid}_*
  Usage:     let ok = h2_internal::validate_h2_field_name(name);
============================================================================
```

## http2/hpack_tables_internal.goose

Source: [http2/hpack_tables_internal.goose:5](../../http2/hpack_tables_internal.goose#L5)

```text
============================================================================
Internal HPACK Static Table & Ring Constants (http2/hpack_tables_internal.goose)
----------------------------------------------------------------------------
  HPACK_STATIC_TABLE[62] (RFC 7541 Appendix A)
    -> get_hpack_static_field(idx) / find_hpack_static_field(name, val)

Usage:
  let field, ok = h2_internal::get_hpack_static_field(2);
============================================================================
```

## http2/internal.goose

Source: [http2/internal.goose:5](../../http2/internal.goose#L5)

```text
============================================================================
Internal HTTP/2 Connection & Scheduler Helpers (http2/internal.goose)
----------------------------------------------------------------------------
  Ingress:   validate_h2_{continuation_state,empty_frame_streak}
             check_h2_control_frame_flood / handle_h2_{headers,push_promise,rst_stream}_*
  Scheduler: {link,unlink}_stream_to_urgency_bucket / refresh_active_urgency_buckets
             apply_urgency_anti_starvation / scan_urgency_mask_for_write / idle prio

Usage:
  let closed = h2_internal::is_closed_stream_id(conn, stream_id);
============================================================================
```

## http2/server_session.goose

Source: [http2/server_session.goose:6](../../http2/server_session.goose#L6)

```text
============================================================================
Sans-IO HTTP/2 Edge Server Session (http2/server_session.goose)
----------------------------------------------------------------------------
  H2EdgeSession (wire_in 16 KiB, wire_out 144 KiB, pooled 64 KiB header blocks)
    -> feed bytes -> h2_edge_poll_event{,_spill,_view}
    -> h2_edge_send_headers{,_spill} (HEADERS + CONTINUATION)

Usage:
  var ev = http2::H2EdgeEvent { .. };
  let has_ev = http2::h2_edge_poll_event(sess, ev);
============================================================================
```

## net/io_host_internal.goose

Source: [net/io_host_internal.goose:6](../../net/io_host_internal.goose#L6)

```text
============================================================================
IoLink / io_uring Tag Bit Layout and IoLinkSlot Quarantine Lifecycle

  IoLink.raw (core/io/types.goose):
    bits 48..63  owner (u16)
    bits 32..47  gen   (u16, non-zero, wraps 65535 -> 1)
    bits  0..31  slot  (u32)

  host_uring_tag user_data:
    bits 48..63  op    (1=ACCEPT, 2=CONNECT, 3=RECV, 4=SEND, 5=POLL_W)
    bits 32..47  gen   (u16, non-zero, wraps 65535 -> 1)
    bits  0..31  slot  (u32)
    0xFFFFFFFFFFFFFFFF reserved for HOST_URING_CANCEL_TAG

  IoLinkSlot quarantine state machine:
    [Connecting/Listening/Open: in_use=true]
       |
       | release_host_slot (non-virtual)
       v
    in_use=false, state=Closing, cancel backend ops, tcp_close(fd)
       |
       |-- (uring/RIO && any of 7 inflight flags true) --> stay Closing
       |      until handle_closing_uring_cqe / RIO drain clears all 7 flags
       v
    finalize_host_slot: gen = next_link_gen(gen), push to free_link_head
============================================================================
```

## net/io_host_loop_internal.goose

Source: [net/io_host_loop_internal.goose:6](../../net/io_host_loop_internal.goose#L6)

```text
============================================================================
net::Host Event Loop Ordering, Re-Entrancy, and Completion Ownership

  1. dispatch_host_wakes   snapshot pending=len; emit [0..pending];
                           shift [pending..len] left (keeps re-entrant wakes)
  2. dispatch_host_timers  reschedule/retire slot BEFORE callback runs
  3. dispatch_virtual_links
       snapshot virt_head list -> batch[]
       drain_virtual_slot: emit Writable -> re-check slot (slot, gen) -> RX
  4. backend poll (epoll shards / kqueue / RIO / io_uring)
       epoll shards: drain all with timeout 0, else wait <= 5 ms on shard 0
       io_uring CQE -> host_match_any_uring_tag (reject CANCEL_TAG, gen==0)
         |-- Closing -> handle_closing_uring_cqe (close stray accept fd,
         |              finalize only once all 7 inflight flags clear)
         |-- RECV    -> recycle pbuf bid on EVERY exit; re-arm if F_MORE==0
         +-- SEND    -> F_MORE sets tx_notif_pending; partial re-arm and
                        Writable wait until !tx_inflight && !tx_notif_pending
============================================================================
```

## quic/endpoint.goose

Source: [quic/endpoint.goose:36](../../quic/endpoint.goose#L36)

```text
=========================================================================
quic/endpoint.goose - Bidirectional Sans-IO QUIC Endpoint (RFC 9000/9001)
-------------------------------------------------------------------------

  QuicEpEndpointSlot (Nest, <= 256)    QuicEpConnSlot (Nest, O(1) conn_id/CID maps)
    +-> retry_secret / reset_secret      +-> 8 enum/mask fields + 13 bool flags
    +-> retry_seen_hashes[..64]          +-> role: Client | Server
    +-> stateless_tx[..4]                +-> CID demux: O(1) open-addressed map
    +-> NestFifo (<= 4096 global)        +-> stream arena + slab freelist
        addr <= 16, dgram <= 32/conn + explicit drop telemetry

  Key Discard & Handshake Latches:
    Initial --(cli: 1st HS TX, srv: 1st HS RX)--> init_keys_discarded=true
    HS --(confirmed && !needs_ack_hs && tx done)--> hs_keys_discarded=true
    Client: vn_processed (1-shot VN/Retry), client_dcid_locked (1st Init)
    Server: handshake_confirmed + handshake_done_sent_or_queued on Est.

  Path / Probe / Close Gates:
    PATH_RESPONSE -> clamped to 3x anti-amplification budget
    try_emit_ep_app_packet -> snapshots 24 fields, defer rollback on fail
    Closing -> CONNECTION_CLOSE backoff: 5 ms << min(count, 6) (320 ms)
    Teardown -> zeroize keys, crypto bufs, reset tokens, dgrams, paths

=========================================================================
```

## server/reactor_accel_internal.goose

Source: [server/reactor_accel_internal.goose:6](../../server/reactor_accel_internal.goose#L6)

```text
============================================================================
Accelerated Slot Quarantine, CQE Tag Layout, and Zero-Copy SEND Ownership

  [Active: slot_accel=true] --(close / error)--> reactor_quarantine_or_reset
      |                                                |
      | (no inflight ops)            (RX/TX/F_NOTIF inflight on RIO/uring)
      v                                                v
  reset + slot_gen++                 [Quarantined: slot_quarantined=true]
  free_reactor_conn_slot               |-- uring: cancel slot SQEs
      ^                                |-- wait for RX, TX, F_NOTIF CQEs
      |                                v
      +--- reactor_finalize_quarantined_slot (all inflight flags false)

  io_uring user_data (net/accel.goose):
    bits 32..35  kind (1=ACCEPT, 2=RECV, 3=SEND, 4=POLL, 5=EPOLL)
    bits 16..31  slot_gen (non-zero, wraps 65535 -> 1)
    bits  0..15  slot (< REACTOR_ACCEL_SLOTS = 2048)

  RIO tokens (net/accel.goose):
    socket_context   bits 16..31 slot_gen | bits 0..15 slot (< 256)
    request_context  bits  8..23 tx bid (when rio_tx_cq == 0) | bits 0..7 tag
                     (1=RX, 2=TX)

  Zero-copy SEND lifetime:
    SEND CQE -> tx_inflight = false
      |-- F_MORE set   -> tx_notif_pending = true (slab & close held)
      |-- F_NOTIF CQE  -> tx_notif_pending = false -> release slab / close
============================================================================
```

## server/reactor_async_internal.goose

Source: [server/reactor_async_internal.goose:6](../../server/reactor_async_internal.goose#L6)

```text
============================================================================
AsyncHttpConn / ParkedHttpRequest 4-Tuple Identity and Wake Ownership

  Ev(link) -> link_to_conn[lslot] -> conn_idx
                verify: conns[conn_idx].in_use && conn.link.raw == link.raw

  reserve_parked_http_slot(conn_idx, is_h2, stream_id)
    |-- parked.gen = next_non_zero_gen_u16(parked.gen)   (never 0)
    |-- parked stores 4-tuple: (conn_idx, link.raw, conn_seq, gen)
    |-- conn.parked_count++
    +-> returns WakeToken { owner=HTTP_SERVER, gen, slot, stream_id, req_seq }

  handle_http_wake_event(token)
    |-- check 1: parked.in_use && parked.gen == token.gen
    |-- check 2: conn.in_use && conn.link.raw == parked.link.raw
    |            && conn.req_seq == parked.conn_seq
    |-- mismatch -> dispatch_stale_resume (ResumeHandler) [+ release slot]
    +-- match    -> restore request -> resume H2 or H1 (unpause H1 RX)

  Close gate (close_after_tx):
    defers close_async_http_conn while tx_len > 0 || pending_h1_sync
    || parked_count > 0. Teardown clears link_to_conn only if it matches.
============================================================================
```

## spar/effect.goose

Source: [spar/effect.goose:13](../../spar/effect.goose#L13)

```text
=========================================================================
Single-loop Sans-IO symmetry (Client, Server, Proxy share one Effect loop)

  Caller owns: rx_buf (const u8[:]), out (u8[:]), clock (now_ns: u64)
  Signature:   step(conn, input, consumed: i64&, out: u8[:], now_ns: u64)
                 -> Effect

  Client:  SendHead -> Send -> Bytes -> Deliver(Headers/Data/Trailers)
  Server:  Bytes -> Deliver(Headers/Data/Trailers) -> SendHead -> Send
  Proxy:   H2 Deliver(Headers { head })
             -> H1 Input.SendHead { view: head }  (same frame, 0 copy)
             -> H1 Effect.Send { data: out[..n] }

  Ownership & lifetime:
    * Effect.Deliver borrows input.data or codec scratch/quill.entries;
      valid only until the next step() call on that codec.
    * Effect.Send borrows caller-owned out[..written]; caller drains or
      copies it before reusing out for the next step().
    * If out.len cannot fit the outbound frame/head, step() emits
      Effect.Close { err: ProtoError.OutputFull, ... } without truncating.
    * consumed advances strictly by decoded bytes for the emitted Effect.

  Error-then-close sequencing (pending_close):
    1. Fatal wire error requiring a reply stores pending_close + wire code
       and returns Effect.Send (H1 4xx response or H2 GOAWAY).
    2. Next Input.Flush (or step entry) calls effect_close_pending(),
       clearing both pending fields and returning Effect.Close.
=========================================================================
```

## spar/h1.goose

Source: [spar/h1.goose:8](../../spar/h1.goose#L8)

```text
============================================================================
HTTP/1.1 Sans-IO State Machine (zero globals, zero [>..], ~1.7 KiB H1Conn)
----------------------------------------------------------------------------
  Inbound:
    StartLine --(CL == 0 / no req body / 1xx,204,304)--> keep_alive ? StartLine : Done
    StartLine --(CL > 0 or close-delim resp)-----------> FixedBody --(done)--> StartLine/Done
    StartLine --(TE: chunked)--------------------------> ChunkSize <-> ChunkData -> ChunkCrlf
                                                            |
                                                         (size==0)
                                                            v
                                                        ChunkTrailer -(CRLFCRLF)-> StartLine/Done
  Error-then-close (Role.Server):
    any phase --(syntax/smuggle/limit/timeout)--> write 4xx -> pending_close -> Flush -> Close

  Outbound (orthogonal tx_chunked / tx_body_rem):
    SendHead -> optional auto Host + CL/TE framing -> SendData (raw or chunked) -> 0\r\n\r\n
============================================================================
```

## spar/h2.goose

Source: [spar/h2.goose:4](../../spar/h2.goose#L4)

```text
============================================================================
Module map:
  Input.Bytes -> parse_h2_frame_header -> h2_handle_* -> H2Conn.streams
              -> Effect.{NeedBytes, Send, Deliver, Timer, Close}
  Input.{SendHead, SendData, ResetStream, GoAway, Flush}
              -> hpack_encode_block / frame writer -> Effect.Send

State diagram:
  NeedClientPreface --(24B PRI preface)--> NeedInitialSettings
                    --(peer SETTINGS)---> Ready
                    --(GOAWAY / err)----> GoAwaySent -> Closed

Frame header layout (RFC 9113 Section 4.1, 9 bytes big-endian):
  +------------------+------+-------+---+-----------------------+
  |    Length (24)   | Type | Flags | R | Stream Identifier(31) |
  +------------------+------+-------+---+-----------------------+

Usage:
  var h2 = H2Conn { role: Role.Server, .. };
  var consumed: i64 = 0;
  let eff = h2_step(h2, Input.Bytes { data: wire, eof: false }, consumed, out[..], now_ns);

Non-goals: server push, RFC 7540 priorities, TLS, socket I/O.
============================================================================
```

## spar/proxy.goose

Source: [spar/proxy.goose:17](../../spar/proxy.goose#L17)

```text
============================================================================
Zero-Copy QuillView Bridge (single call frame, zero header byte buffering)
----------------------------------------------------------------------------
  C2P -> h2_step(p.h2) -> Deliver(Headers { head: QuillView })
                            | (same frame; head borrows p.h2.scratch)
                            v
                          h1_step(p.h1, SendHead { view: head }) -> P2S

  S2P -> h1_step(p.h1) -> Deliver(Headers { head: QuillView })
                            | (same frame; head borrows S2P wire)
                            v
                          h2_step(p.h2, SendHead { view: head }) -> P2C

  Serialization: when active_h2_stream != 0, proxy_should_defer_h2 peeks the
    9-byte frame header and enqueues non-active stream IDs while leaving
    their raw frames in C2P until the active H1 exchange completes.
============================================================================
```

## spar/quill.goose

Source: [spar/quill.goose:12](../../spar/quill.goose#L12)

```text
============================================================================
Quill Zero-Copy Offset Layout
----------------------------------------------------------------------------
  wire:    const u8[:]     (caller RX buffer; H1 headers & raw H2 literals)
  scratch: u8[..16384]     (decoded HPACK dynamic/Huffman strings only)
  static:  HPACK_STATIC_*  (RFC 7541 Appendix A, indices 1..61)

  QuillEntry (12 B packed, max 128 = 1,536 B):
    +----------+----------+----------+----------+---------+-------+-----+-------+
    | name_off | name_len | val_off  | val_len  | name_id | s_idx | src | flags |
    |   u16    |   u16    |   u16    |   u16    |   u8    |  u8   |  u8 |  u8   |
    +----------+----------+----------+----------+---------+-------+-----+-------+
  src_kind: 0=wire, 1=scratch, 2=static name + scratch val, 3=static both
  known_mask: bit (name_id) for KnownId 0..37; bloom: 2-bit folded FNV-1a
============================================================================
```

## spar/tunnel.goose

Source: [spar/tunnel.goose:12](../../spar/tunnel.goose#L12)

```text
============================================================================
Deterministic Simulation Tunnel (zero globals, zero [>..], ~690 KiB stack)
----------------------------------------------------------------------------
  +--------------+  c2p  +-------------+  p2s  +--------------+
  | H2Conn       | ----> | ProxyBridge | ----> | H1Conn       |
  | (Client)     | <---- | (H2S + H1C) | <---- | (Server)     |
  +--------------+  p2c  +-------------+  s2p  +--------------+

  Each pipe stores 64 fixed TunnelPackets (data: u8[..2048], deliver_at_ns).
  Deliver times stay monotonic per pipe so jitter coalesces bursts without
  reordering bytes; max_chunk = 1 splits reads at 1 byte on receive.
============================================================================
```
