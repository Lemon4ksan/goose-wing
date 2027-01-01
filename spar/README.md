# spar

`spar/` is the minimal Sans-IO HTTP/1.1, HTTP/2, HPACK, and proxy slice of
`goose-wing`, with zero mutable globals, zero resizable `[>..]` arrays, zero
`goose-crypto` dependency, and one
`step(conn, input, consumed, out, now_ns) -> Effect` loop over the zero-copy
`Quill` offset table.

## Entrypoint and C shim

Import [`wing_spar.goose`](../wing_spar.goose) (`namespace wing_spar;`). Its
sidecar [`wing_spar.build`](../wing_spar.build) compiles only
[`shim/core_base.c`](../shim/core_base.c) (118 lines: DSE-immune
`wing_secure_zeroize*`, constant-time value barriers `wing_ct_barrier_*`, and
`wing_ct_copy_bytes`).

To avoid pulling in `core::` globals (`g_sim`, `G_BROTLI_DICT_IDX`,
`G_CTABLES`), `url::` (`g_opaque_nonce_counter`), or
`SorinS/goose-crypto@v1.0.0`, `wing_spar.goose` imports only
`Lemon4ksan/goose-core@v0.1.3`, `core_base`, and `rfc.huffman_tables_internal`.

## Files

| File | Lines | Contents |
| :--- | ---: | :--- |
| [`airbrake.goose`](airbrake.goose) | 82 | `SPAR_AIRBRAKE_POLICY` constants; imports `core/time/{gcra,airbrake}.goose` |
| [`molt.goose`](molt.goose) | 13 | Forwarder re-exporting `core/io/molt.goose` into `wing_spar` |
| [`nest.goose`](nest.goose) | 13 | Forwarder re-exporting `core/io/nest.goose` into `wing_spar` |
| [`quill.goose`](quill.goose) | 664 | `ProtoError`, `Quill`, and `QuillView`: up to 128 12-byte offset entries (`wire`, 16 KB `scratch`, HPACK static table) |
| [`effect.goose`](effect.goose) | 169 | `Role`, `Input`, `HttpEvent`, `Effect`, RFC error maps, `effect_close_pending` |
| [`hpack.goose`](hpack.goose) | 1,093 | RFC 7541 HPACK codec with 5.0 KiB fixed dynamic table (`entries[128]`, `arena[4096]`) |
| [`h1.goose`](h1.goose) | 984 | HTTP/1.1 Sans-IO state machine (`H1Conn`, ~1.7 KiB), chunked coding, trailers, CL/TE rejection |
| [`h2.goose`](h2.goose) | 1,123 | HTTP/2 Sans-IO state machine (`H2Conn`, up to 16 streams), flow control, Rapid Reset cap |
| [`proxy.goose`](proxy.goose) | 538 | `ProxyBridge`: translates H2 server and H1 client over `QuillView` with zero header byte copy |
| [`tunnel.goose`](tunnel.goose) | 816 | `Tunnel` deterministic simulation harness (~690 KiB stack) with seeded `ChaosConfig` pipes |

## Public API

`scripts/check_module_isolation.py` treats this table as the visibility boundary
for cross-file calls inside `spar/` (symbols in the `Function` column are
public; any omitted `fn` is private to its file).

| Function | File | Description |
| :--- | :--- | :--- |
| `quill_reset` | `quill.goose` | Clears header entries and wipes scratch if marked sensitive |
| `quill_scratch_append` | `quill.goose` | Appends bytes into `scratch` and returns `(off, len, ok)` |
| `quill_push_validated` | `quill.goose` | Validates and records one header entry in `Quill` |
| `quill_push_h1_wire` | `quill.goose` | Fast-path push for pre-scanned HTTP/1.x wire header lines |
| `quill_view` | `quill.goose` | Builds a zero-copy `QuillView` over `wire` and `scratch` |
| `quill_name` | `quill.goose` | Resolves an entry's header name slice from `QuillView` |
| `quill_val` | `quill.goose` | Resolves an entry's header value slice from `QuillView` |
| `quill_find_id` | `quill.goose` | Returns the entry index for a `KnownId` or `-1` |
| `quill_might_have` | `quill.goose` | Queries the 2-bit folded FNV-1a header Bloom filter |
| `known_id_slot` | `quill.goose` | Maps a `KnownId` to its bit slot (`0..37`) or sentinel `63` |
| `is_valid_authority` | `quill.goose` | Validates an HTTP `:authority` / `Host` value |
| `is_valid_h2_method` | `quill.goose` | Validates an HTTP/2 `:method` token value |
| `is_valid_h2_scheme` | `quill.goose` | Validates an HTTP/2 `:scheme` RFC 3986 scheme value |
| `is_valid_h2_path` | `quill.goose` | Validates an HTTP/2 `:path` origin-form or `*` value |
| `is_fatal_proto_err` | `effect.goose` | Returns true for fatal errors beyond `None` and `Incomplete` |
| `proto_err_to_h2_code` | `effect.goose` | Maps a `ProtoError` to its RFC 9113 HTTP/2 error code |
| `proto_err_to_http_status` | `effect.goose` | Maps a `ProtoError` to its HTTP/1.1 status code or `0` |
| `effect_close_pending` | `effect.goose` | Clears stored close error state and returns `Effect.Close` |
| `hpack_dyn_set_max` | `hpack.goose` | Clamps dynamic table limit and queues a size update |
| `hpack_decode_block` | `hpack.goose` | Decodes an HPACK header block into `Quill` |
| `hpack_encode_block` | `hpack.goose` | Encodes a `QuillView` header block with rollback on error |
| `h1_reset` | `h1.goose` | Resets an `H1Conn` state machine for connection reuse |
| `h1_step` | `h1.goose` | Advances the HTTP/1.1 Sans-IO state machine by one `Effect` |
| `parse_h2_frame_header` | `h2.goose` | Parses a 9-byte RFC 9113 HTTP/2 frame header |
| `h2_find_stream` | `h2.goose` | Finds the active slot index for an HTTP/2 stream ID |
| `h2_prepare_data_frame` | `h2.goose` | Debits HTTP/2 flow-control windows and writes only the 9-byte DATA frame header |
| `h2_step` | `h2.goose` | Advances the HTTP/2 Sans-IO state machine by one `Effect` |
| `proxy_reset` | `proxy.goose` | Resets both proxy codecs and the stream queue |
| `proxy_step_client` | `proxy.goose` | Steps client-side H2 ingress through `ProxyBridge` |
| `proxy_step_upstream` | `proxy.goose` | Steps upstream H1 ingress through `ProxyBridge` |
| `proxy_flush_client` | `proxy.goose` | Drains pending H2 control frames into `out` |
| `proxy_tick` | `proxy.goose` | Advances header and flood timers on both proxy codecs |
| `run_spar_dst_suite` | `tunnel.goose` | Runs the deterministic simulation suite for a given seed |

Forwarders: `airbrake.goose` defines `SPAR_AIRBRAKE_POLICY` and imports
`core/time/{gcra,airbrake}.goose`; `molt.goose` and `nest.goose` re-export
`core/io/{molt,nest}.goose` without wrappers. See
[`core/README.md`](../core/README.md#public-api) for those exported functions.

## Lifetime and error contract

- `Effect.Deliver` slices borrow `input.data` or codec `scratch` and
  `quill.entries`. Consume or forward them before the next `step()` call on that
  codec.
- `Effect.Send` borrows caller-owned `out[..n]`. Drain or copy `out[..n]` before
  reusing `out`.
- Fatal wire errors that require a reply store `pending_close`, return
  `Effect.Send` (HTTP/1.1 `4xx` or HTTP/2 `GOAWAY`), and emit `Effect.Close` on
  the next `Input.Flush` or `step()`.
- If `out` cannot fit the outbound frame or head, `step()` returns
  `Effect.Close { err: ProtoError.OutputFull, ... }` without truncating.

## Verification

```bash
goose check --bce-lines wing_spar.goose
goose-lit tests/lit/wire_cross/verify_spar_dst.goose
```

[`tests/lit/wire_cross/verify_spar_dst.goose`](../tests/lit/wire_cross/verify_spar_dst.goose)
checks nine deterministic scenarios: muxed H2-to-H1 forwarding, 1-byte split
reads, jittered coalescing, Slowloris timeouts, Rapid Reset, CL+TE and TE+CL
smuggling rejection, H2 trailers, HPACK dynamic table size updates, and
`molt`/`nest`/ `airbrake` drain, ABA, and flood limits.

See [`docs/architecture.md`](../docs/architecture.md) and
[`README.md`](../README.md) for how `spar` fits alongside `wing` and `wing_h1`.
