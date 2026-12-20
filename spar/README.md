# spar

`spar/` is the minimal Sans-IO HTTP/1.1, HTTP/2, HPACK, and proxy slice of
`goose-wing`. Every file has zero mutable globals, zero resizable `[>..]`
arrays, and zero `goose-crypto` dependency. Codecs implement one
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
