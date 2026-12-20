# spar

`spar/` is the minimal Sans-IO HTTP/1.1, HTTP/2, HPACK, and proxy slice of
`goose-wing`, with zero mutable globals, zero resizable `[>..]` arrays, zero
`goose-crypto` dependency, and one
`step(conn, input, consumed, out, now_ns) -> Effect` loop over the zero-copy
`Quill` offset table.

## Entrypoint and C shim

Import [`wing_spar.goose`](../wing_spar.goose) (`namespace wing_spar;`). Its
sidecar [`wing_spar.build`](../wing_spar.build) compiles only
[`shim/core_base.c`](../shim/core_base.c) (163 lines: `wing_mulhi_u64`,
`wing_memchr`, DSE-immune `wing_secure_zeroize*`, constant-time value barriers,
and `wing_ct_copy_bytes`).

To avoid pulling in `core::` globals (`g_sim`, `g_opaque_nonce_counter`,
`G_BROTLI_DICT_IDX`, `G_CTABLES`) or `SorinS/goose-crypto@v0.9.9`,
`wing_spar.goose` imports only granular `core.bytes.*`, `core.math.*`,
`core.io.cursor`, `core.ufcs_base`, and `rfc.huffman_tables_internal`.

## Files

| File | Lines | Contents |
| :--- | ---: | :--- |
| [`airbrake.goose`](airbrake.goose) | 91 | `Airbrake` (24 B): per-connection Slowloris deadline, CONTINUATION cap, and 1 s Rapid Reset window |
| [`molt.goose`](molt.goose) | 91 | `MoltSlot` and `MoltPhase`: quarantine and generation-drain lifecycle gate for reusable slots |
| [`nest.goose`](nest.goose) | 92 | `NestSlot<T>` and `NestHandle`: generational handle pool over caller-owned slices with ABA checks |
| [`quill.goose`](quill.goose) | 607 | `Quill` and `QuillView`: up to 128 12-byte offset entries (`wire`, 16 KB `scratch`, HPACK static table) |
| [`effect.goose`](effect.goose) | 186 | `Role`, `ProtoError`, `Input`, `HttpEvent`, `Effect`, RFC error maps, `effect_close_pending` |
| [`hpack.goose`](hpack.goose) | 1,073 | RFC 7541 HPACK codec with 5.0 KiB fixed dynamic table (`entries[128]`, `arena[4096]`) |
| [`h1.goose`](h1.goose) | 931 | HTTP/1.1 Sans-IO state machine (`H1Conn`, ~1.7 KiB), chunked coding, trailers, CL/TE rejection |
| [`h2.goose`](h2.goose) | 1,024 | HTTP/2 Sans-IO state machine (`H2Conn`, up to 16 streams), flow control, Rapid Reset cap |
| [`proxy.goose`](proxy.goose) | 446 | `ProxyBridge`: translates H2 server and H1 client over `QuillView` with zero header byte copy |
| [`tunnel.goose`](tunnel.goose) | 791 | `Tunnel` deterministic simulation harness (~690 KiB stack) with seeded `ChaosConfig` pipes |

## Public API

`scripts/check_module_isolation.py` treats this table as the visibility boundary
for cross-file calls inside `spar/` (symbols in the `Function` column are
public; any omitted `fn` is private to its file).

| Function | File | Description |
| :--- | :--- | :--- |
| `airbrake_reset` | `airbrake.goose` | Clears deadlines and flood counters for connection reuse |
| `airbrake_arm_header` | `airbrake.goose` | Arms the Slowloris header deadline and resets `cont_count` |
| `airbrake_disarm_header` | `airbrake.goose` | Clears an active header deadline and continuation count |
| `airbrake_header_expired` | `airbrake.goose` | Returns true when an armed header deadline has elapsed |
| `airbrake_note_cont` | `airbrake.goose` | Counts a CONTINUATION frame and rejects past the cap |
| `airbrake_advance_rst_window` | `airbrake.goose` | Rolls the 1 s Rapid Reset window forward |
| `airbrake_check_reset` | `airbrake.goose` | Counts an inbound RST_STREAM and rejects bursts over cap |
| `molt_arm` | `molt.goose` | Transitions `Free -> Live` with a new non-zero generation |
| `molt_begin_op` | `molt.goose` | Admits one in-flight operation on a `Live` slot |
| `molt_begin_drain` | `molt.goose` | Transitions `Live` to `Ready` or `Draining` |
| `molt_finish_op` | `molt.goose` | Completes an operation and promotes `Draining -> Ready` |
| `molt_can_reclaim` | `molt.goose` | Returns true when a slot is `Ready` with zero active ops |
| `molt_reclaim` | `molt.goose` | Transitions `Ready -> Free`, keeping `generation` for ABA checks |
| `nest_acquire` | `nest.goose` | Acquires the first `Free` slot and returns a `NestHandle` |
| `nest_lookup` | `nest.goose` | Returns the slot index for a live matching handle or `-1` |
| `nest_begin_op` | `nest.goose` | Admits one in-flight operation for a live handle |
| `nest_begin_drain` | `nest.goose` | Starts draining a live slot matching a handle |
| `nest_finish_op` | `nest.goose` | Finishes an in-flight operation on a matching handle |
| `nest_reclaim` | `nest.goose` | Reclaims a `Ready` slot and resets its payload to default |
| `quill_reset` | `quill.goose` | Clears header entries and wipes scratch if marked sensitive |
| `quill_scratch_append` | `quill.goose` | Appends bytes into `scratch` and returns `(off, len, ok)` |
| `quill_push_validated` | `quill.goose` | Validates and records one header entry in `Quill` |
| `quill_view` | `quill.goose` | Builds a zero-copy `QuillView` over `wire` and `scratch` |
| `quill_name` | `quill.goose` | Resolves an entry's header name slice from `QuillView` |
| `quill_val` | `quill.goose` | Resolves an entry's header value slice from `QuillView` |
| `quill_find_id` | `quill.goose` | Returns the entry index for a `KnownId` or `-1` |
| `quill_might_have` | `quill.goose` | Queries the 2-bit folded FNV-1a header Bloom filter |
| `known_id_slot` | `quill.goose` | Maps a `KnownId` to its bit slot (`0..37`) or sentinel `63` |
| `is_valid_authority` | `quill.goose` | Validates an HTTP `:authority` / `Host` value |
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
| `h2_step` | `h2.goose` | Advances the HTTP/2 Sans-IO state machine by one `Effect` |
| `proxy_reset` | `proxy.goose` | Resets both proxy codecs and the stream queue |
| `proxy_step_client` | `proxy.goose` | Steps client-side H2 ingress through `ProxyBridge` |
| `proxy_step_upstream` | `proxy.goose` | Steps upstream H1 ingress through `ProxyBridge` |
| `proxy_flush_client` | `proxy.goose` | Drains pending H2 control frames into `out` |
| `proxy_tick` | `proxy.goose` | Advances header and flood timers on both proxy codecs |
| `run_spar_dst_suite` | `tunnel.goose` | Runs the deterministic simulation suite for a given seed |

## Lifetime and error contract

- `Effect.Deliver` slices borrow `input.data` or codec `scratch` and
  `quill.entries`. Consume or forward them before the next `step()` call on that
  codec.
- `Effect.Send` borrows caller-owned `out[..n]`. Drain or copy `out[..n]`
  before reusing `out`.
- Fatal wire errors that require a reply store `pending_close`, return
  `Effect.Send` (HTTP/1.1 `4xx` or HTTP/2 `GOAWAY`), and emit `Effect.Close` on
  the next `Input.Flush` or `step()`.
- If `out` cannot fit the outbound frame or head, `step()` returns
  `Effect.Close { err: ProtoError.OutputFull, ... }` without truncating.

## Verification

```bash
goose check --bce-lines wing_spar.goose
goose-lit tests/lit/verify_spar_dst.goose
```

[`tests/lit/verify_spar_dst.goose`](../tests/lit/verify_spar_dst.goose) checks
nine deterministic scenarios: muxed H2-to-H1 forwarding, 1-byte split reads,
jittered coalescing, Slowloris timeouts, Rapid Reset, CL+TE and TE+CL smuggling
rejection, H2 trailers, HPACK dynamic table size updates, and `molt`/`nest`/
`airbrake` drain, ABA, and flood limits.

See [`docs/architecture.md`](../docs/architecture.md) and
[`README.md`](../README.md) for how `spar` fits alongside `wing` and `wing_h1`.
