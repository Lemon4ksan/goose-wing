# `dns`

Package `dns` (`namespace wing_dns;`, alias locally with
`namespace dns = wing_dns;` if desired) provides a deterministic,
zero-allocation DNS engine conforming to RFC 1035 wire messaging, RFC 2181 TTL
handling, RFC 9460 HTTPS/SVCB Resource Records (Type 65), RFC 8484
DNS-over-HTTPS (DoH), and RFC 5861 Stale-While-Revalidate caching for
`goose-wing`.

All parsers, serializers, and cache lookups operate without dynamic heap
allocations on the hot path, using stack-bounded buffers (`u8[..N]`) and
zero-copy byte slices (`const u8[:]`). Internal-only wire and LRU helpers live
in `namespace dns_internal`.

Standalone `wing_dns` depends only on `goose_core` (1 C shim:
`shim/core_base.c`, zero `goose-crypto` or `goose-url`), or compose it via
`wing_base` + `import wing_base.dns;`:

```goose
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import wing_dns from "Lemon4ksan/goose-wing@v0.9.0";

namespace dns = wing_dns;

var query: u8[..512] = [];
let ok = dns::build_query("example.com", 1, 0x1234, query);

let resp, parsed = dns::parse_response(query[..]);
```

## Public API Reference

### 1. RFC 9460 HTTPS and SVCB Resource Records (`dns/svcb.goose`)

```goose
struct HttpsRecord {
    priority:        u16           = 0,
    target_name:     u8[..255]     = [],
    alpns:           u8[..32][..4] = [],
    port:            u16           = 443,
    no_default_alpn: bool          = false,
    ipv4_hints:      u32[..8]      = [],
    ipv6_hints:      u8[16][..8]   = [],
    ech_config_list: u8[..512]     = [],
    has_ech:         bool          = false,
}

struct MandatorySvcParams {
    has_unsupported: bool = false,
    has_ech:         bool = false,
}

fn parse_mandatory_svc_param(val: const u8[:]) -> MandatorySvcParams, bool
fn parse_https_svc_params(rec: HttpsRecord&, rdata: const u8[:]) -> bool
```

`HttpsRecord` models RFC 9460 Type 65 parameters for ALPN extraction (`h2`,
`h3`), port overrides, IPv4/IPv6 address hints, and Encrypted Client Hello
(`ech_config_list`). `rec.parse_https_svc_params(rdata)` validates strictly
ascending `SvcParamKey` order, checks mandatory key lists, and rolls back `rec`
on malformed or incompatible records.

### 2. RFC 1035 DNS Wire Codec (`dns/wire.goose`)

```goose
struct Response {
    tx_id:          u16              = 0,
    rcode:          u8               = rfc::DNS_RCODE_NOERROR,
    is_response:    bool             = false,
    question_count: u16              = 0,
    answer_count:   u16              = 0,
    a_records:      u32[..8]         = [],
    aaaa_records:   u8[16][..8]      = [],
    https_records:  HttpsRecord[..4] = [],
    min_ttl_sec:    u32              = 0,
}

fn encode_name<B>(domain: const u8[:], out: B&) -> bool
fn decode_name<B>(raw: const u8[:], idx: i64&, out: B&) -> bool
fn build_query<B>(domain: const u8[:], qtype: u16, tx_id: u16, out: B&) -> bool
fn build_query_into(domain: const u8[:], qtype: u16, tx_id: u16, out: u8[:]) -> i64, bool
fn build_query_edns<B>(domain: const u8[:], qtype: u16, tx_id: u16, opt: Edns0Options, out: B&) -> bool
fn build_query_edns_into(domain: const u8[:], qtype: u16, tx_id: u16, opt: Edns0Options, out: u8[:]) -> i64, bool
fn parse_response(raw: const u8[:]) -> Response, bool
```

`build_query` constructs standard 12-byte header + question queries.
`build_query_into` and `build_query_edns_into` write into a caller-owned `u8[:]`
and return `(bytes_written, ok)`. `decode_name` resolves RFC 1035 §4.1.4
compression pointers (`0xC0`) with loop detection (max 127 jumps) and
backward-only verification. `parse_response` rejects truncated packets and
returns `(Response, bool)` for IN-class A, AAAA, and HTTPS answers, enforcing
RFC 9460 §2.5.1 uncompressed `TargetName` rules.

### 3. DNS Cache with TTL & Stale-While-Revalidate (`dns/cache.goose`)

```goose
enum CacheStatus { Fresh, Stale, Expired }

struct CacheEntry {
    domain:          u8[..255]        = [],
    qtype:           u16              = rfc::DNS_QTYPE_A,
    ipv4_hints:      u32[..8]         = [],
    ipv6_hints:      u8[16][..8]      = [],
    https_records:   HttpsRecord[..2] = [],
    inserted_at_sec: i64              = 0,
    ttl_sec:         u32              = 300,
    stale_ttl_sec:   u32              = 86400,
    valid:           bool             = false,
    lru_prev:        i32              = -1,
    lru_next:        i32              = -1,
}

struct Cache {
    entries:  CacheEntry[..16] = [],
    lru_head: i32              = -1,
    lru_tail: i32              = -1,
}

fn lookup(cache: const Cache&, domain: const u8[:], qtype: u16, now_sec: i64) -> const CacheEntry?, CacheStatus
fn insert(cache: Cache&, entry: const CacheEntry&)
```

`Cache` provides fixed 16-entry LRU storage with RFC 5861 Stale-While-Revalidate
grace periods (default 24h). `cache.lookup` returns a zero-copy
`const CacheEntry?` alongside `CacheStatus.Fresh` when within TTL,
`CacheStatus.Stale` during the grace window, or `(null, CacheStatus.Expired)`
past expiration.

### 4. DNS over HTTPS (DoH) Wire Helpers (`dns/doh.goose`)

```goose
struct DohResolver {
    endpoint: u8[..256] = "https://cloudflare-dns.com/dns-query",
    use_post: bool      = true,
}

fn build_doh_post_body<B>(domain: const u8[:], qtype: u16, tx_id: u16, out: B&) -> bool
fn build_doh_get_url<B>(server_url: const u8[:], domain: const u8[:], qtype: u16, out: B&) -> bool
```

`build_doh_post_body` formats standard `application/dns-message` bodies.
`build_doh_get_url` encodes Base64URL `?dns=` query parameters adhering to RFC
8484 §4.1.

### 5. DNS over TLS (DoT, RFC 7858) Framing & Stream Exchange (`dns/dot.goose`)

```goose
struct DotResolver {
    host:       u8[..128] = "1.1.1.1",
    sni:        u8[..128] = "cloudflare-dns.com",
    port:       u16       = rfc::DOT_DEFAULT_PORT,
    timeout_ms: u32       = 5000,
}

fn encode_dot_frame<B>(dns_msg: const u8[:], out: B&) -> bool
fn decode_dot_frame(wire: const u8[:]) -> const u8[:], i64, bool
fn build_dot_query<B>(domain: const u8[:], qtype: u16, tx_id: u16, out: B&) -> bool
fn dot_exchange_stream<Io>(io: Io&, domain: const u8[:], qtype: u16, tx_id: u16, out_resp: Response&, timeout_ms: u32 = 5000) -> bool
```

`encode_dot_frame` and `decode_dot_frame` implement RFC 7858 §3.3 (RFC 1035
§4.2.2) 2-octet big-endian length framing. `dot_exchange_stream<Io>` runs a
query/response exchange over any established `<Io>` stream conforming to
`core::stream_send` and `core::stream_recv` (such as
`tls::TlsIoStream<net::Transport.Tcp>`).

### Internal cross-file contracts

Cross-file helpers shared within `dns/` (public `build_query_edns` plus
`wing_dns_internal` routines invoked by `dns/{cache,dot,svcb,wire}.goose`):

| Symbol | File | Namespace | Role |
| :--- | :--- | :--- | :--- |
| `build_query_edns` | `dns/wire.goose` | `wing_dns` | Builds RFC 6891 EDNS0 query with OPT pseudo-RR |
| `bump_cache_lru_tick` | `dns/internal.goose` | `wing_dns_internal` | Updates monotonic LRU tick for a cache slot |
| `decode_name_with_budget` | `dns/internal.goose` | `wing_dns_internal` | Decodes compressed DNS name under jump budget |
| `detach_lru` | `dns/internal.goose` | `wing_dns_internal` | Unlinks a cache slot from the LRU list |
| `effective_entry_ttl` | `dns/internal.goose` | `wing_dns_internal` | Computes effective positive or negative entry TTL |
| `encode_clean_name` | `dns/internal.goose` | `wing_dns_internal` | Encodes validated dot-trimmed wire domain labels |
| `find_cache_slot` | `dns/internal.goose` | `wing_dns_internal` | Looks up matching `(domain, qtype)` cache slot |
| `init_slot_at_tail` | `dns/internal.goose` | `wing_dns_internal` | Initializes a free cache slot at LRU tail |
| `invalidate_conflicting_cache_entries` | `dns/internal.goose` | `wing_dns_internal` | Drops entries invalidated by a new insert |
| `is_valid_wire_domain` | `dns/internal.goose` | `wing_dns_internal` | Validates DNS wire label and length bounds |
| `parse_answers` | `dns/internal.goose` | `wing_dns_internal` | Parses DNS answer section records into `Response` |
| `parse_https_svc_params_status` | `dns/internal.goose` | `wing_dns_internal` | Parses HTTPS `SvcParams` with status code |
| `parse_questions` | `dns/internal.goose` | `wing_dns_internal` | Validates and skips DNS question section entries |
| `parse_trailing_sections` | `dns/internal.goose` | `wing_dns_internal` | Parses authority and more sections |
| `place_entry_at_tail` | `dns/internal.goose` | `wing_dns_internal` | Writes entry into slot and links at LRU tail |
| `read_dns_u16` | `dns/internal.goose` | `wing_dns_internal` | Reads big-endian `u16` at offset |
| `serialize_header` | `dns/internal.goose` | `wing_dns_internal` | Writes 12-byte RFC 1035 DNS header |
| `skip_questions` | `dns/internal.goose` | `wing_dns_internal` | Skips question section during CNAME scan |
| `skip_records_detect_cname` | `dns/internal.goose` | `wing_dns_internal` | Skips records while flagging CNAME presence |
| `strip_trailing_dot` | `dns/internal.goose` | `wing_dns_internal` | Strips one trailing `.` from a domain slice |
