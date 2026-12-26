# `http` (`namespace wing_http`)

Zero-allocation HTTP engine (`namespace wing_http;`, alias locally with
`namespace http = wing_http;` if desired) supporting HTTP/1.1 framing,
Structured Fields (RFC 8941 / RFC 9651), Binary HTTP (RFC 9292), Oblivious HTTP
(RFC 9458), Message Signatures (RFC 9421), Digest Fields (RFC 9530), Problem
Details (RFC 9457), Compression Dictionaries (RFC 9842), Multipart form-data,
and protocol extensions.

## Public API

### Header Map & HTTP/1.1 Header Processing (`headers.goose`)

```goose
enum HeaderParseError {
    None, LineTooLong, MalformedStatusLine, MalformedHeaderLine,
    InvalidHeaderName, InvalidHeaderValue, ObsFoldRejected,
    DuplicateContentLength, InvalidContentLength, SmugglingConflict,
    TooManyHeaders, ArenaExhausted,
}
enum WellKnownHeader
struct HeaderEntry
struct HeaderMap
struct HeaderView
root struct OverflowArena

fn reset_overflow_arena(arena: OverflowArena&)
fn append_header(map: HeaderMap&, name: const u8[:], value: const u8[:]) -> bool
fn append_header_spill(map: HeaderMap&, arena: OverflowArena&, name: const u8[:], val: const u8[:], flags: u8 = 0) -> bool
fn set_header(map: HeaderMap&, name: const u8[:], value: const u8[:], is_sensitive: bool = false)
fn set_or_replace(map: HeaderMap&, name: const u8[:], value: const u8[:], is_sensitive: bool = false) -> bool
fn set_or_replace_spill(map: HeaderMap&, arena: OverflowArena&, name: const u8[:], value: const u8[:], flags: u8 = 0) -> bool
fn get_header(map: const HeaderMap&, name: const u8[:]) -> const u8[:]
fn get_header_spill(map: const HeaderMap&, arena: const OverflowArena&, name: const u8[:]) -> const u8[:]
fn has_header(map: const HeaderMap&, name: const u8[:]) -> bool
fn has_header_spill(map: const HeaderMap&, arena: const OverflowArena&, name: const u8[:]) -> bool
fn entry_name_spill(map: const HeaderMap&, arena: const OverflowArena&, entry: const HeaderEntry&) -> const u8[:]
fn entry_value_spill(map: const HeaderMap&, arena: const OverflowArena&, entry: const HeaderEntry&) -> const u8[:]
fn header_count_spill(map: const HeaderMap&, arena: const OverflowArena&) -> i64
fn header_entry_at_spill(map: const HeaderMap&, arena: const OverflowArena&, idx: i64) -> const HeaderEntry&, bool
fn is_token_in_connection_header_spill(map: const HeaderMap&, arena: const OverflowArena&, token: const u8[:]) -> bool
fn get_combined<B>(map: const HeaderMap&, name: const u8[:], out: B&, max_out_len: i64 = 8192) -> bool
fn get_combined_spill<B>(map: const HeaderMap&, arena: const OverflowArena&, name: const u8[:], out: B&, max_out_len: i64 = 65535) -> bool
fn remove_header(map: HeaderMap&, name: const u8[:]) -> bool
fn remove_header_spill(map: HeaderMap&, arena: OverflowArena&, name: const u8[:]) -> bool
fn clear(map: HeaderMap&)
fn reset_for_keep_alive(map: HeaderMap&)
fn header_view_name(v: const HeaderView&, entry: const HeaderEntry&) -> const u8[:]
fn header_view_value(v: const HeaderView&, entry: const HeaderEntry&) -> const u8[:]
fn header_view_get(v: const HeaderView&, name: const u8[:]) -> const u8[:], bool
fn header_view_copy_to_spill(v: const HeaderView&, out_map: HeaderMap&, out_arena: OverflowArena&) -> bool
fn serialize_headers(map: const HeaderMap&, out: u8[>..]&)
fn parse_headers(raw_input: const u8[:], map: HeaderMap&, allow_obs_fold: bool = false, mode: H1ResponseParseMode = H1ResponseParseMode.Strict) -> HeaderParseError
fn parse_request_headers(raw_input: const u8[:], map: HeaderMap&, allow_obs_fold: bool = false) -> HeaderParseError
fn parse_response_headers(raw_input: const u8[:], map: HeaderMap&, allow_obs_fold: bool = false) -> HeaderParseError
fn strip_hop_by_hop_headers(src: const HeaderMap&, dst: HeaderMap&)
```

`HeaderMap` stores HTTP headers in fixed inline slots (`HeaderEntry`) backed by
a contiguous byte buffer without heap allocation. `WellKnownHeader` provides
O(1) slot indexing for common headers, while `OverflowArena` supports oversized
header blocks. `get_combined` joins duplicate header fields with commas per RFC
9110 §5.3 while refusing to fold `Set-Cookie`. `parse_headers`,
`parse_request_headers`, and `parse_response_headers` reject `obs-fold` line
continuations by default and detect `Content-Length` / `Transfer-Encoding`
request smuggling conflicts. `strip_hop_by_hop_headers` removes RFC 9110 §7.6.1
hop-by-hop fields and any tokens nominated by `Connection`.

```goose
var headers = http::HeaderMap { .. };
let err = http::parse_request_headers(raw_wire, headers);
if err == http::HeaderParseError.None {
    let host = headers.get_header("Host");
}
```

### Structured Field Values (`sfv.goose`, RFC 8941 / RFC 9651)

```goose
enum SfType
struct SfItem
struct SfParameter
struct SfParameterizedItem
struct SfDictEntry

fn parse_sf_item(input: const u8[:]) -> SfParameterizedItem, bool
fn parse_sf_list(input: const u8[:], out_items: SfParameterizedItem[..16]&) -> bool
fn parse_sf_dict(input: const u8[:], out_entries: SfDictEntry[..16]&) -> bool
fn sf_decode_display_string<B>(raw: const u8[:], out: B&) -> bool
fn sf_serialize_item<B>(item: const SfItem&, out: B&)
fn sf_serialize_parameters<B>(params: const SfParameter[:], out: B&)
fn sf_serialize_dict_entry<B>(entry: const SfDictEntry&, out: B&)
```

Structured Field parsers decode RFC 9651 Items, Lists
(`SfParameterizedItem[..16]`), and Dictionaries (`SfDictEntry[..16]`) classified
by `SfType` (`Integer`, `Decimal`, `String`, `Token`, `Binary`, `Boolean`,
`Date`, `DisplayString`). Each `SfParameterizedItem` pairs a bare `SfItem` with
up to 8 `SfParameter` key-value pairs, and each `SfDictEntry` holds a single
item or an inner list of up to 16 `SfItem` elements
(`inner_items: SfItem[..16]`). `sf_decode_display_string` decodes and validates
percent-encoded UTF-8 Display Strings (`%"..."` per RFC 9651 §3.3.8).

### Binary HTTP & Oblivious HTTP (`bhttp.goose`, `ohttp.goose`, RFC 9292 / RFC 9458)

```goose
struct BhttpRequest
struct BhttpResponse
struct OhttpKeyConfig
struct OhttpSession

fn bhttp_encode_request(req: const BhttpRequest&, out: u8[..8192]&) -> i32
fn bhttp_decode_request(raw: const u8[:], out: BhttpRequest&) -> bool
fn bhttp_encode_response(res: const BhttpResponse&, out: u8[..8192]&) -> i32
fn bhttp_decode_response(raw: const u8[:], out: BhttpResponse&) -> bool
fn parse_ohttp_key_config(raw: const u8[:], out: OhttpKeyConfig&) -> bool
fn parse_ohttp_key_configs(raw: const u8[:], out: OhttpKeyConfig[..4]&, out_count: i32&) -> bool
fn ohttp_seal_request(cfg: const OhttpKeyConfig&, ephemeral_sk: const u8[32]&, inner_bhttp: const u8[:], out: u8[..8192]&, out_len: i32&, session: OhttpSession&) -> bool
fn ohttp_open_request(skR: const u8[:], enc_request: const u8[:], out: u8[..8192]&, out_len: i32&, session: OhttpSession&) -> bool
fn ohttp_seal_response(session: OhttpSession&, response_nonce: const u8[:], response: const u8[:], out: u8[..8192]&, out_len: i32&) -> bool
fn ohttp_open_response(session: const OhttpSession&, enc_response: const u8[:], out: u8[..8192]&, out_len: i32&) -> bool
```

`BhttpRequest` and `BhttpResponse` represent known-length Binary HTTP messages
(RFC 9292 §3.2 and §3.3) that encode into `u8[..8192]` buffers and return the
written byte count (`i32`) or `-1` on capacity overflow. `OhttpKeyConfig`
describes RFC 9458 §3 HPKE key configurations (key ID, KEM, KDF, and AEAD
identifiers) parsed individually or from an `application/ohttp-keys` directory
of up to 4 entries (`OhttpKeyConfig[..4]`). `OhttpSession` keeps the HPKE
context across `application/ohttp-req` request encapsulation and
`application/ohttp-res` response decryption.

### HTTP Message Signatures (`signatures.goose`, RFC 9421)

```goose
struct SignatureParams

fn sign_request(req: Request&, params: const SignatureParams&, secret_key: const u8[:]) -> bool
fn verify_signature(req: const Request&, label: const u8[:], params: const SignatureParams&, key_bytes: const u8[:], now_sec: i64 = 0) -> bool
fn sign_response(res: Response&, req: const Request&, params: const SignatureParams&, secret_key: const u8[:]) -> bool
fn verify_response_signature(res: const Response&, req: const Request&, label: const u8[:], params: const SignatureParams&, key_bytes: const u8[:], now_sec: i64 = 0) -> bool
fn sign_request_ed25519(req: Request&, key_id: const u8[:], private_key: const u8[:]) -> bool
fn verify_request_ed25519(req: const Request&, key_id: const u8[:], public_key: const u8[:], now_sec: i64 = 0) -> bool
fn sign_response_ed25519(res: Response&, req: const Request&, key_id: const u8[:], private_key: const u8[:]) -> bool
fn verify_response_ed25519(res: const Response&, req: const Request&, key_id: const u8[:], public_key: const u8[:], now_sec: i64 = 0) -> bool
```

`SignatureParams` configures the key identifier, signature algorithm,
creation/expiration timestamps, and covered message components for RFC 9421
`Signature-Input` and `Signature` headers. Response signing and verification
functions bind the response signature base to the initiating `Request` via the
`;req` parameter when requested. When `now_sec > 0`, verification enforces
`created` and `expires` timestamp bounds.

### Digest Fields (`digest_fields.goose`, RFC 9530)

```goose
fn set_content_digest(req: Request&, alg: const u8[:] = "sha-256") -> bool
fn set_repr_digest(req: Request&, alg: const u8[:] = "sha-256") -> bool
fn set_want_content_digest(req: Request&, want_algorithms: const u8[:] = "sha-256=10")
fn set_want_repr_digest(req: Request&, want_algorithms: const u8[:] = "sha-256=10")
fn set_response_content_digest(res: Response&, alg: const u8[:] = "sha-256") -> bool
fn apply_response_digest_if_wanted(req: const Request&, res: Response&) -> bool
fn verify_request_content_digest(req: const Request&) -> bool
fn verify_request_repr_digest(req: const Request&) -> bool
fn verify_response_content_digest(res: const Response&) -> bool
fn verify_response_repr_digest(res: const Response&) -> bool
```

Computes, formats, and verifies RFC 9530 `Content-Digest`, `Repr-Digest`,
`Want-Content-Digest`, and `Want-Repr-Digest` Structured Field byte sequence
dictionaries (`sha-256=:<base64>:`, `sha-512=:<base64>:`) over request and
response payloads.

### Problem Details for HTTP APIs (`problem.goose`, RFC 9457)

```goose
struct ProblemDetails

fn parse_problem_details(json_src: const u8[:], out: ProblemDetails&) -> bool
fn serialize_problem_details<B>(problem: const ProblemDetails&, out: B&)
fn new_problem_response(problem: const ProblemDetails&) -> Response
fn write_problem_response(res: Response&, problem: const ProblemDetails&)
fn respond_problem(res: Response&, status_code: i32, title: const u8[:], detail: const u8[:] = "", type_uri: const u8[:] = "")
```

`ProblemDetails` models RFC 9457 machine-readable error documents (`type_uri`,
`title`, `status`, `detail`, `instance`, and extension fields) serialized with
content type `application/problem+json`.

### MIME Media Types, Multipart Form-Data & Byte Ranges (`mime.goose`, `multipart.goose`)

```goose
struct MediaType
enum MultipartError {
    None, InvalidBoundary, MissingInitialBoundary, MalformedPartHeader,
    MissingClosingBoundary, TooManyParts, PartTooLarge, HeaderTooLarge,
    TotalSizeExceeded,
}
struct MultipartOptions
struct MultipartPart
struct MultipartMessage
struct MultipartWriter
struct RangeSpec
struct NormalizedRange
struct RangeSet

fn parse_media_type(raw: const u8[:]) -> MediaType, bool
fn parse_content_disposition(raw: const u8[:]) -> MediaType, bool
fn parse_multipart(body: const u8[:], boundary: const u8[:], options: MultipartOptions = MultipartOptions { .. }) -> MultipartMessage, MultipartError
fn new_multipart_writer(boundary: const u8[:] = "") -> MultipartWriter, bool
fn multipart_content_type(w: const MultipartWriter&) -> u8[..128]
fn write_field(w: MultipartWriter&, name: const u8[:], value: const u8[:]) -> bool
fn write_file(w: MultipartWriter&, field_name: const u8[:], filename: const u8[:], content_type: const u8[:], data: const u8[:]) -> bool
fn finish(w: MultipartWriter&) -> bool
fn multipart(req: Request&, w: MultipartWriter&) -> bool
fn parse_range_header(header_val: const u8[:], resource_len: i64, with_coalesce: bool = true, max_ranges: i32 = 16) -> RangeSet, RangeError
fn evaluate_if_range(if_range_header: const u8[:], etag: const u8[:], mod_unix_sec: i64) -> bool
```

`MediaType` stores a parsed type, subtype, and up to 16 parameters
(`params: MediaTypeParam[..16]`) for RFC 9110 §8.3 `Content-Type` and RFC 6266
`Content-Disposition` headers. `parse_multipart` scans boundaries with
Boyer-Moore-Horspool (`bmh_find`) while enforcing `MultipartOptions` ceilings on
part count, per-part size, header size, and total memory budget (mitigating
CVE-2023-24536). `MultipartWriter` builds RFC 7578 `multipart/form-data`
payloads for client uploads (`write_field`, `write_file`, `finish`, and
`req.multipart(w)`) with CSPRNG boundary generation and CRLF/NUL injection
rejection. `parse_range_header` validates and coalesces RFC 9110 §14.1.2 byte
`Range` intervals (`RangeSpec`, `NormalizedRange`, `RangeSet`), and
`evaluate_if_range` checks RFC 9110 §13.1.5 `If-Range` validators.

### Compression Dictionary Transport (`compression_dict.goose`, RFC 9842)

```goose
struct DictionaryParams
struct DictionaryEntry
struct DictionaryCache

fn parse_use_as_dictionary_header(header_val: const u8[:]) -> DictionaryParams, bool
fn encode_dcz_frame<B>(out: B&, dict_hash: const u8[32]&, compressed_payload: const u8[:]) -> bool
fn encode_dcb_frame<B>(out: B&, dict_hash: const u8[32]&, compressed_payload: const u8[:]) -> bool
fn decode_dcz_header(wire: const u8[:], out_hash: u8[32]&) -> const u8[:], bool
fn decode_dcb_header(wire: const u8[:], out_hash: u8[32]&) -> const u8[:], bool
fn dictionary_cache_insert(cache: DictionaryCache&, origin: const u8[:], match_pattern: const u8[:], id_str: const u8[:], body: const u8[:], ttl_sec: u32, now_sec: i64) -> bool
fn dictionary_lookup_for_request(cache: const DictionaryCache&, origin: const u8[:], url_path: const u8[:], now_sec: i64) -> u8[..64], bool
```

Implements RFC 9842 Compression Dictionary Transport. `DictionaryParams` holds
parsed `Use-As-Dictionary` parameters (`match_pattern`, `match_dest`, `id_str`,
`dict_type`, `ttl_sec`). `encode_dcz_frame` and `decode_dcz_header` handle the
40-byte Zstandard `dcz` magic header and 32-byte SHA-256 dictionary hash;
`encode_dcb_frame` and `decode_dcb_header` handle the 36-byte Brotli `dcb`
header. `DictionaryCache` stores per-origin `DictionaryEntry` records and
returns the longest-matching SFV `Available-Dictionary` hash (`u8[..64], bool`).

### Early Hints & CASPER Golomb-Coded Sets (`early_hints.goose`, RFC 8297)

```goose
struct EarlyHintLink
struct EarlyHintsResponse
struct CasperSet

fn parse_link_header<E>(raw: const u8[:], out_links: E&) -> bool
fn parse_early_hints(status: u16, raw_link_header: const u8[:]) -> EarlyHintsResponse, bool
fn format_early_hints_http1<B>(hints: const EarlyHintsResponse&, req_no_early_hints: const u8[:], out: B&) -> bool
fn casper_lookup_and_insert(set: CasperSet&, path: const u8[:], etag: const u8[:]) -> bool
fn encode_casper_cookie<B>(set: const CasperSet&, out_cookie: B&) -> bool
fn decode_casper_cookie(cookie: const u8[:], set: CasperSet&) -> bool
```

`EarlyHintsResponse` stores up to 16 `EarlyHintLink` entries (`target_uri`,
`rel`, `as_attr`, `crossorigin`, `fetchpriority`, `mime_type`) parsed from RFC
8288 `Link` headers on `103 Early Hints` responses. `format_early_hints_http1`
emits the HTTP/1.1 `103 Early Hints` block unless suppressed by
`No-Early-Hints: 1`. `CasperSet` maintains a Golomb-coded set ($P = 64$) of
browser-cached assets encoded in the Base64url `x-casper` cookie to skip
redundant preload hints.

### Client-Cert Header, Resumable Uploads & Security Metadata (`client_cert.goose`, `resumable_upload.goose`, `security_txt.goose`)

```goose
struct ResumableUploadState
struct SecurityTxt

fn parse_client_cert(raw: const u8[:], out_der: u8[..4096]&) -> bool
fn encode_client_cert<B>(der: const u8[:], out: B&) -> bool
fn parse_client_cert_chain(raw: const u8[:], out_certs: u8[..4096][..4]&) -> bool
fn init_resumable_upload(total_size: i64, chunk_size: i64 = 65536) -> ResumableUploadState
fn format_upload_creation_request(req: Request&, endpoint: const u8[:], first_chunk: const u8[:], is_complete: bool) -> bool
fn format_upload_chunk_request(req: Request&, state: const ResumableUploadState&, chunk: const u8[:], is_complete: bool) -> bool
fn parse_security_txt(content: const u8[:], now_epoch: i64 = 0) -> SecurityTxt
fn format_security_txt<B>(sec: const SecurityTxt&, out: B&)
```

`client_cert.goose` encodes and decodes RFC 9440 `Client-Cert` (`u8[..4096]`)
and `Client-Cert-Chain` (`u8[..4096][..4]`) Structured Field byte sequences for
reverse-proxy mTLS termination. `resumable_upload.goose` implements
`draft-ietf-httpbis-resumable-upload` state tracking (`ResumableUploadState`)
and formats `Upload-Draft-Interop-Version`, `Upload-Complete`, `Upload-Length`,
and `application/partial-upload` `PATCH` chunk headers. `security_txt.goose`
parses and serializes RFC 9116 `/.well-known/security.txt` policies
(`SecurityTxt`), validating mandatory `Contact`, `Expires`, and `Canonical`
fields.

### Caching Extensions, Priority & Protocol Metadata (`altsvc.goose`, `forwarded.goose`, `hsts.goose`, `incremental.goose`, `novarysearch.goose`, `priority.goose`, `status_diagnostics.goose`, `targeted_cache.goose`, `trace.goose`)

```goose
// http/altsvc.goose (RFC 7838)
struct AltSvcEndpoint
struct AltSvcCache
fn parse_altsvc_header<E>(raw: const u8[:], out_endpoints: E&) -> bool, bool
fn lookup_h3(cache: const AltSvcCache&, origin: const u8[:], now_sec: i64, out_ep: AltSvcEndpoint&) -> bool
fn format_altsvc_header<B>(out: B&, proto: const u8[:], port:        u16, max_age_sec: u32 = 86400, persist: bool = true)

// http/hsts.goose (RFC 6797)
struct HstsDirective
struct HstsCache
fn parse_hsts_header(raw: const u8[:]) -> HstsDirective, bool
fn is_hsts_host(cache: const HstsCache&, hostname: const u8[:], now_sec: i64) -> bool
fn hsts_cache_update(cache: HstsCache&, hostname: const u8[:], raw_header: const u8[:], now_sec: i64) -> bool
fn hsts_upgrade_url<B>(cache: const HstsCache&, raw_url: const u8[:], now_sec: i64, out_url: B&) -> bool
fn hsts_entry_host(cache: const HstsCache&, entry: const HstsEntry&) -> const u8[:]
fn hsts_active_count(cache: const HstsCache&, now_sec: i64) -> i64

// http/forwarded.goose (RFC 7239)
struct ForwardedElement
fn parse_forwarded_header(raw: const u8[:], out_elements: ForwardedElement[..8]&) -> i64
fn format_forwarded_element<B>(elem: const ForwardedElement&, out: B&)
fn append_forwarded_header(out_headers: HeaderMap&, elem: const ForwardedElement&) -> bool

// http/priority.goose (RFC 9218)
struct PriorityParam
fn parse_priority(raw: const u8[:], default_incremental: bool = false) -> PriorityParam, bool
fn serialize_priority<B>(p: const PriorityParam&, out: B&)

// http/incremental.goose (RFC 9849)
fn parse_incremental_header(val: const u8[:]) -> bool, bool
fn is_incremental_requested(headers: const HeaderMap&) -> bool
fn append_incremental_header(out_headers: HeaderMap&, incremental: bool) -> bool
fn format_incremental_refused_proxy_status<B>(out: B&, proxy_name: const u8[:])

// http/novarysearch.goose (RFC 9847)
struct NoVarySearch
fn parse_no_vary_search(raw: const u8[:]) -> NoVarySearch, bool
fn is_param_ignored(nvs: const NoVarySearch&, key: const u8[:]) -> bool
fn normalize_query_for_cache<B>(raw_query: const u8[:], nvs: const NoVarySearch&, out: B&)

// http/targeted_cache.goose (RFC 9213)
fn parse_targeted_cache_control_headers(map: const HeaderMap&, target_name: const u8[:] = "", opts: CacheControlParseOptions = CacheControlParseOptions { .. }) -> CacheControl
fn check_target_cache_control(map: const HeaderMap&, target_name: const u8[:], cc: CacheControl&) -> bool

// http/status_diagnostics.goose (RFC 9211 / RFC 9209)
struct CacheStatusEntry
struct ProxyStatusEntry
fn parse_cache_status_header(raw: const u8[:], out_entries: CacheStatusEntry[..8]&) -> i64
fn format_cache_status<B>(entry: const CacheStatusEntry&, out: B&)
fn parse_proxy_status_header(raw: const u8[:], out_entries: ProxyStatusEntry[..8]&) -> i64
fn format_proxy_status<B>(entry: const ProxyStatusEntry&, out: B&)

// http/trace.goose (W3C Trace Context)
struct Traceparent
struct Tracestate
fn parse_traceparent(raw: const u8[:]) -> Traceparent, bool
fn format_traceparent<B>(tp: const Traceparent&, out: B&)
fn parse_tracestate(raw: const u8[:]) -> Tracestate, bool
fn format_tracestate<B>(ts: const Tracestate&, out: B&)
```

These extension modules handle origin service discovery, transport security,
intermediary forwarding, priority scheduling, cache key normalization, and
distributed tracing:

| Module | Specification | Purpose and Bounded Capacities |
| :--- | :--- | :--- |
| `http/altsvc.goose` | RFC 7838 | Parses `Alt-Svc` headers and caches up to 16 origins (`AltSvcOriginEntry[..16]`) with exponential failure backoff for HTTP/3 (`h3`) endpoint promotion. |
| `http/hsts.goose` | RFC 6797 | Parses `Strict-Transport-Security`, maintains a 256-entry arena-backed dynamic `HstsCache` plus static preload list, and upgrades `http://` URLs to `https://`. |
| `http/forwarded.goose` | RFC 7239 | Parses and formats up to 8 `Forwarded` proxy hops (`ForwardedElement[..8]`) with `by`, `for`, `host`, and `proto` attributes. |
| `http/priority.goose` | RFC 9218 | Parses and serializes extensible HTTP `Priority` dictionaries (`urgency` in `0..7` and `incremental` boolean flag). |
| `http/incremental.goose` | RFC 9849 | Parses and formats `Incremental: ?1` headers and `incremental_refused` `Proxy-Status` diagnostics. |
| `http/novarysearch.goose` | RFC 9847 | Normalizes URL query strings for cache lookup by stripping ignored query parameters (`params`, `except`, `key-order`). |
| `http/targeted_cache.goose` | RFC 9213 | Evaluates `<target>-Cache-Control` and `CDN-Cache-Control` headers with precedence over `Cache-Control`. |
| `http/status_diagnostics.goose` | RFC 9211 / RFC 9209 | Parses and formats up to 8 `Cache-Status` (`CacheStatusEntry[..8]`) and `Proxy-Status` (`ProxyStatusEntry[..8]`) intermediary diagnostic entries. |
| `http/trace.goose` | W3C Trace Context | Validates and formats 55-byte `traceparent` headers and up to 32 `tracestate` vendor pairs (`TracestateMember[..32]`). |

### Endpoint Contracts (`contract.goose`)

```goose
struct EmptyPart {}
struct EndpointSpec<Params, Query, ReqBody, ResBody> { method: u8[..16], path_template: u8[..256] }

fn endpoint<ResBody>(path: const u8[:], method: const u8[:] = "GET") -> EndpointSpec<EmptyPart, EmptyPart, EmptyPart, ResBody>
fn query_endpoint<Query, ResBody>(path: const u8[:], method: const u8[:] = "GET") -> EndpointSpec<EmptyPart, Query, EmptyPart, ResBody>
fn body_endpoint<ReqBody, ResBody>(path: const u8[:], method: const u8[:] = "POST") -> EndpointSpec<EmptyPart, EmptyPart, ReqBody, ResBody>
```

Shared transport-free endpoint specifications consumed by `server/app.goose` and
`client/contract.goose`. `header_has_token` (`headers.goose`) and
`encode_chunk`, `encode_chunk_end`, `encode_chunk_trailer`, and
`encode_chunked_payload` (`headers/chunked.goose`) also live in `wing_http` so
`wire/` and `server/` have zero dependency on `client/`.

### Internal cross-file contracts

`scripts/check_module_isolation.py` treats this table and the blocks above as
the visibility boundary for cross-file calls inside `http/`.

| Function | File | Description |
| :--- | :--- | :--- |
| `parse_altsvc_authority` | `http/altsvc.goose` | Parses `host:port` authority from an Alt-Svc quoted string into `AltSvcEndpoint` |
| `field_ingest_source_kind` | `http/bind.goose` | Dispatches DTO field source classification via `ingest_source_kind()` |
| `has_invalid_freshness` | `http/cache/cache_control.goose` | Checks whether `CC_INVALID_FRESHNESS` is set on `CacheControl` |
| `has_max_age` | `http/cache/cache_control.goose` | Checks whether `CC_HAS_MAX_AGE` is set on `CacheControl` |
| `has_max_stale` | `http/cache/cache_control.goose` | Checks whether `CC_HAS_MAX_STALE` is set on `CacheControl` |
| `has_min_fresh` | `http/cache/cache_control.goose` | Checks whether `CC_HAS_MIN_FRESH` is set on `CacheControl` |
| `has_s_maxage` | `http/cache/cache_control.goose` | Checks whether `CC_HAS_S_MAXAGE` is set on `CacheControl` |
| `has_stale_if_error` | `http/cache/cache_control.goose` | Checks whether `CC_STALE_IF_ERROR` is set on `CacheControl` |
| `has_stale_while_revalidate` | `http/cache/cache_control.goose` | Checks whether `CC_STALE_WHILE_REVALIDATE` is set on `CacheControl` |
| `is_immutable` | `http/cache/cache_control.goose` | Checks whether `CC_IMMUTABLE` is set on `CacheControl` |
| `is_must_revalidate` | `http/cache/cache_control.goose` | Checks whether `CC_MUST_REVALIDATE` is set on `CacheControl` |
| `is_must_understand` | `http/cache/cache_control.goose` | Checks whether `CC_MUST_UNDERSTAND` is set on `CacheControl` |
| `is_no_cache` | `http/cache/cache_control.goose` | Checks whether `CC_NO_CACHE` is set on `CacheControl` |
| `is_no_store` | `http/cache/cache_control.goose` | Checks whether `CC_NO_STORE` is set on `CacheControl` |
| `is_only_if_cached` | `http/cache/cache_control.goose` | Checks whether `CC_ONLY_IF_CACHED` is set on `CacheControl` |
| `is_private` | `http/cache/cache_control.goose` | Checks whether `CC_PRIVATE` is set on `CacheControl` |
| `is_proxy_revalidate` | `http/cache/cache_control.goose` | Checks whether `CC_PROXY_REVALIDATE` is set on `CacheControl` |
| `is_public` | `http/cache/cache_control.goose` | Checks whether `CC_PUBLIC` is set on `CacheControl` |
| `parse_cache_control_headers` | `http/cache/cache_control.goose` | Parses `Cache-Control` and optional `Pragma` fallback headers from `HeaderMap` |
| `parse_delta_seconds` | `http/cache/cache_control.goose` | Parses decimal delta-seconds tokens, clamping overflow to `i32::MAX` |
| `entry_has_group` | `http/cache/cache_groups.goose` | Checks case-sensitive `Cache-Groups` membership on a `CachedEntry` (RFC 9875) |
| `invalidate_group` | `http/cache/cache_groups.goose` | Invalidates same-origin `Cache` entries belonging to a group (RFC 9875) |
| `parse_cache_group_list` | `http/cache/cache_groups.goose` | Parses an RFC 9875 List-of-Strings header into `CacheGroupTag[..32]` |
| `abort_writer` | `http/cache/engine.goose` | Marks an in-flight `CacheWriters` flight aborted and frees its slot |
| `acquire_at` | `http/cache/engine.goose` | Acquires a stampede write lock slot, preempting expired or `GiveUp` locks |
| `build_revalidation_headers` | `http/cache/engine.goose` | Builds `If-None-Match` and `If-Modified-Since` headers from a `CachedEntry` |
| `build_revalidation_headers_into` | `http/cache/engine.goose` | Populates `If-None-Match` and `If-Modified-Since` headers into an existing `HeaderMap` |
| `finish_writer` | `http/cache/engine.goose` | Marks an in-flight `CacheWriters` flight completed and frees its slot |
| `invalidate_matching_url` | `http/cache/engine.goose` | Invalidates `Cache` entries matching `target_url` exactly or via No-Vary-Search |
| `release_with_status` | `http/cache/engine.goose` | Releases a `CacheWriters` lock slot and records its terminal `CacheLockStatus` |
| `start_writer_or_join` | `http/cache/engine.goose` | Registers a leader flight or joins an active single-flight entry in `CacheWriters` |
| `compute_apparent_age` | `http/cache/freshness.goose` | Computes saturating `max(0, response_sec - date_sec)` apparent age (RFC 9111) |
| `compute_current_age` | `http/cache/freshness.goose` | Computes `corrected_initial_age + resident_time`, clamped to `MAX_DELTA_SECONDS` |
| `compute_freshness_lifetime` | `http/cache/freshness.goose` | Computes freshness lifetime across `s-maxage`, `max-age`, `Expires`, and heuristics |
| `evaluate_freshness` | `http/cache/freshness.goose` | Evaluates cache entry freshness and revalidation status into `FreshnessMetrics` |
| `is_max_stale_blocked` | `http/cache/freshness.goose` | Checks whether `must-revalidate`, `proxy-revalidate`, or `s-maxage` blocks `max-stale` |
| `parse_age_header` | `http/cache/freshness.goose` | Parses the first member of an `Age` header, clamping overflow to `2147483647` |
| `advance_monotonic_for_age` | `http/cache/internal.goose` | Advances `now_mono_ns` by saturating elapsed wall seconds for age calculation |
| `apply_cached_range_if_requested` | `http/cache/internal.goose` | Serves a `206` byte-range slice from a cached `200` `GET` entry when requested |
| `apply_directive` | `http/cache/internal.goose` | Dispatches one `Cache-Control` directive token to boolean, numeric, or legacy handlers |
| `canonicalize_cache_key_for_request` | `http/cache/internal.goose` | Canonicalizes a request URL and scopes origin-form keys by `Host` in shared caches |
| `compute_expires_lifetime` | `http/cache/internal.goose` | Computes freshness lifetime from `Expires` relative to `ref_sec` (RFC 9111) |
| `compute_last_modified_heuristic` | `http/cache/internal.goose` | Computes heuristic lifetime from `Last-Modified` and `ref_sec` (RFC 9111) |
| `entry_to_response` | `http/cache/internal.goose` | Copies a `CachedEntry` into `Response` and attaches a calculated `Age` header |
| `evaluate_matched_cache_entry_into` | `http/cache/internal.goose` | Evaluates freshness, preconditions, and ranges into caller-owned response buffers |
| `evaluate_stale_allowance` | `http/cache/internal.goose` | Checks whether `max-stale` or `stale-while-revalidate` permits stale serving |
| `evaluate_stale_if_error` | `http/cache/internal.goose` | Checks whether `stale-if-error` permits serving stale content on error (RFC 5861) |
| `extract_vary_value` | `http/cache/internal.goose` | Reads a combined request header value for `Vary` recording, flagging >512 B values |
| `finalize_inflight_cache_writer` | `http/cache/internal.goose` | Finishes or aborts an active `CacheWriters` flight for a `GET` or `HEAD` request |
| `find_matching_entry` | `http/cache/internal.goose` | Searches cache entries for a valid URL and `Vary` match, returning index or `-1` |
| `has_nonempty_header_entry` | `http/cache/internal.goose` | Checks whether `HeaderMap` holds a named entry with a non-whitespace value |
| `has_vary_field` | `http/cache/internal.goose` | Checks whether `field_name` is already recorded in `VaryItem[..16]` |
| `hash_fnv1a` | `http/cache/internal.goose` | Computes a 32-bit FNV-1a hash for cache URL pre-matching |
| `is_fat_get_or_head_request` | `http/cache/internal.goose` | Detects `GET` or `HEAD` requests carrying a body, `Transfer-Encoding`, or `Content-Length` |
| `is_same_cache_origin_urls` | `http/cache/internal.goose` | Checks whether an entry URL matches the origin and relative flag of a base URL |
| `lru_detach` | `http/cache/internal.goose` | Detaches an entry index from the intrusive `Cache` LRU doubly linked list |
| `lru_push_front` | `http/cache/internal.goose` | Inserts an entry index at the MRU head of the intrusive `Cache` LRU list |
| `lru_touch` | `http/cache/internal.goose` | Moves a `Cache` entry index to the MRU head of the intrusive LRU list |
| `matches_revalidated_entry` | `http/cache/internal.goose` | Checks validity, non-zeroed state, URL, and `Vary` match before 304 freshening |
| `parse_cache_url_for_origin` | `http/cache/internal.goose` | Parses an absolute or origin-form URL against a synthetic origin for comparison |
| `parse_field_names` | `http/cache/internal.goose` | Splits comma-separated or quoted field names into `u8[..64][..16]`, flagging overflow |
| `read_next_etag_token` | `http/cache/internal.goose` | Reads the next comma-delimited ETag token while respecting double quotes |
| `request_has_authorization` | `http/cache/internal.goose` | Checks whether request headers include `Authorization` or `Proxy-Authorization` |
| `resolve_same_origin_invalidation_key` | `http/cache/internal.goose` | Resolves a `Location` or `Content-Location` header to a same-origin cache key |
| `response_headers_to_map` | `http/cache/internal.goose` | Copies `Response.headers` into a `HeaderMap` with `status_code` populated |
| `should_strip_from_cache` | `http/cache/internal.goose` | Decides whether a header must be stripped before cache storage |
| `try_acquire_matching_slot` | `http/cache/internal.goose` | Acquires a matching `WriterSlot` if inactive, `GiveUp`, or expired `Waiting` |
| `try_hash_canonical_cache_url` | `http/cache/internal.goose` | Validates an already-canonical cache URL and computes its FNV-1a hash in one pass |
| `acquire_lookup_writer` | `http/cache/store_internal.goose` | Registers a writer flight for lookup and acquires its stampede lock slot |
| `evaluate_matched_cache_entry` | `http/cache/store_internal.goose` | Evaluates freshness, conditional headers, and ranges for a matched cache entry |
| `freshen_304_entry_common` | `http/cache/store_internal.goose` | Validates ETag match and merges a `304` response into a cached entry |
| `freshen_scalable_304_entry` | `http/cache/store_internal.goose` | Freshens a `ScalableCache` entry from a `304` response and updates `ResponseDecision` |
| `invalidate_scalable_on_unsafe` | `http/cache/store_internal.goose` | Invalidates matching URLs and groups in `ScalableCache` after an unsafe method |
| `invalidate_target_if_same_origin` | `http/cache/store_internal.goose` | Invalidates a `Location` or `Content-Location` cache entry if same-origin |
| `is_response_cacheable` | `http/cache/store_internal.goose` | Checks RFC 9111 storage eligibility for a request and response pair |
| `is_unsafe_cache_method` | `http/cache/store_internal.goose` | Checks whether a non-empty HTTP method is unsafe for cache invalidation |
| `resolve_cache_now_ms` | `http/cache/store_internal.goose` | Converts monotonic nanoseconds or wall seconds into clamped milliseconds |
| `resolve_target_cache_name` | `http/cache/store_internal.goose` | Returns configured target cache name for shared caches (defaults to `cdn`) |
| `store_cacheable_response` | `http/cache/store_internal.goose` | Sanitizes headers, records `Vary`/NVS metadata, and stores a `GET`/`HEAD` response |
| `store_scalable_response_with_ts` | `http/cache/store_internal.goose` | Stores a cacheable `GET`/`HEAD` response with timestamps in `ScalableCache` |
| `touch_scalable_lru` | `http/cache/store_internal.goose` | Moves a `ScalableCache` entry index to the MRU head in O(1) |
| `try_serve_stale_on_gateway_error` | `http/cache/store_internal.goose` | Serves a stale entry on 500 or 502..504 when permitted by `stale-if-error` |
| `evaluate_cache_if_range` | `http/cache/validators.goose` | Evaluates `If-Range` against strong ETag or HTTP-date (RFC 9110 Section 13.1.5) |
| `match_if_match` | `http/cache/validators.goose` | Matches `If-Match` wildcard or ETag list using strong comparison |
| `match_if_none_match` | `http/cache/validators.goose` | Matches `If-None-Match` wildcard or ETag list using weak comparison |
| `matches_vary` | `http/cache/validators.goose` | Checks incoming request headers against a recorded `VarySnapshot` |
| `parse_etag` | `http/cache/validators.goose` | Parses a weak or strong quoted ETag header value into `EntityTag` |
| `record_vary_snapshot` | `http/cache/validators.goose` | Captures `Vary` field values from request headers and flags `*` poisoning |
| `sanitize_for_storage` | `http/cache/validators.goose` | Strips hop-by-hop, cookie, challenge, security, and private headers before caching |
| `strong_eq` | `http/cache/validators.goose` | Compares two `EntityTag` values with strong equality (both non-weak) |
| `try_merge_cached_headers_304` | `http/cache/validators.goose` | Merges `304` headers into cached `HeaderMap` with rollback on overflow |
| `weak_eq` | `http/cache/validators.goose` | Compares two `EntityTag` values byte-for-byte ignoring weakness flags |
| `accumulate_want_digest_weights` | `http/codec_internal.goose` | Parses RFC 9530 `Want-*-Digest` SF dictionary weights (0..10) |
| `append_client_cert_chain_item` | `http/codec_internal.goose` | Decodes one SFV Byte Sequence item into a `Client-Cert-Chain` DER slot |
| `apply_dictionary_entry` | `http/codec_internal.goose` | Applies one `Use-As-Dictionary` SF dictionary entry to `DictionaryParams` |
| `apply_streaming_digest_entry` | `http/codec_internal.goose` | Registers a `sha-256` or `sha-512` SF entry on `StreamingDigestVerifier` |
| `bhttp_append_varint` | `http/codec_internal.goose` | Encodes and appends a QUIC-style varint prefix for Binary HTTP |
| `bhttp_decode_indet_field_section` | `http/codec_internal.goose` | Decodes a `0x00`-terminated indeterminate-length BHTTP header section |
| `bhttp_decode_indet_tail` | `http/codec_internal.goose` | Decodes headers, content chunks, and trailers for indeterminate-length BHTTP |
| `bhttp_decode_known_info_section` | `http/codec_internal.goose` | Decodes a known-length BHTTP 1xx informational field section |
| `bhttp_decode_tail` | `http/codec_internal.goose` | Decodes known-length BHTTP headers, body, trailers, and trailing zero padding |
| `bhttp_encode_indet_field_section` | `http/codec_internal.goose` | Encodes a `0x00`-terminated indeterminate-length BHTTP field section |
| `bhttp_encode_indet_tail` | `http/codec_internal.goose` | Encodes headers, content, and trailers for indeterminate-length BHTTP |
| `bhttp_encode_known_field_section` | `http/codec_internal.goose` | Encodes a length-prefixed known-length BHTTP header or trailer section |
| `bhttp_encode_tail` | `http/codec_internal.goose` | Encodes known-length BHTTP headers, body, and trailers after control data |
| `bhttp_put_len_bytes` | `http/codec_internal.goose` | Appends a varint length prefix and byte slice with capacity checking |
| `compress_dcb_payload` | `http/codec_internal.goose` | Compresses payload bytes with Brotli using a shared RFC 9842 `dcb` dictionary |
| `compute_digest_bytes` | `http/codec_internal.goose` | Computes raw `sha-256` or `sha-512` digest bytes for RFC 9530 |
| `dict_entry_matches_request` | `http/codec_internal.goose` | Checks origin, TTL, destination, and URL pattern match on a `DictionaryEntry` |
| `find_matching_dict_entry_index` | `http/codec_internal.goose` | Finds an existing `DictionaryCache` slot matching origin and ID or pattern |
| `find_oldest_dict_entry_index` | `http/codec_internal.goose` | Finds the first invalid or oldest `DictionaryCache` slot for eviction |
| `is_dcz_legacy_magic` | `http/codec_internal.goose` | Checks the 4-byte legacy `dcz` header magic prefix and minimum length |
| `is_dcz_rfc9842_magic` | `http/codec_internal.goose` | Checks the 8-byte RFC 9842 `dcz` header magic prefix and minimum length |
| `is_skippable_ohttp_key_config` | `http/codec_internal.goose` | Validates whether an unsupported OHTTP key configuration can be skipped |
| `is_valid_sf_string_value` | `http/codec_internal.goose` | Checks printable ASCII without unescaped quotes or backslashes for SF strings |
| `negotiate_compression_dictionary` | `http/codec_internal.goose` | Verifies `Available-Dictionary`, `Dictionary-ID`, and `Accept-Encoding` for `dcz`/`dcb` |
| `ohttp_build_hdr` | `http/codec_internal.goose` | Packs the 7-byte OHTTP header (`key_id`, `kem_id`, `kdf_id`, `aead_id`) |
| `ohttp_derive_response_aead` | `http/codec_internal.goose` | Derives OHTTP response AEAD key and nonce from HPKE export and nonce |
| `ohttp_replay_cache_insert` | `http/codec_internal.goose` | Inserts an `enc` hash into `OhttpReplayCache`, evicting an expired or LRU slot |
| `ohttp_replay_cache_touch` | `http/codec_internal.goose` | Updates the access clock for a matching `OhttpReplayCache` entry |
| `ohttp_request_info` | `http/codec_internal.goose` | Builds the 29-byte OHTTP HPKE request `info` label and header buffer |
| `ohttp_strike_is_fresh` | `http/codec_internal.goose` | Checks whether an `enc` hash is absent from both `OhttpStrikeRegister` epochs |
| `ohttp_strike_record` | `http/codec_internal.goose` | Records an `enc` hash Bloom signature in `OhttpStrikeRegister` |
| `ohttp_suite_supported` | `http/codec_internal.goose` | Checks whether `(kem_id, kdf_id, aead_id)` is a supported RFC 9458 HPKE suite |
| `populate_dict_entry` | `http/codec_internal.goose` | Copies origin, pattern, destinations, ID, body, hash, and TTL into `DictionaryEntry` |
| `reset_bhttp_request` | `http/codec_internal.goose` | Clears fields, headers, trailers, and body on a `BhttpRequest` |
| `reset_bhttp_response` | `http/codec_internal.goose` | Resets status, informational list, headers, trailers, and body on a `BhttpResponse` |
| `resolve_bhttp_request_control` | `http/codec_internal.goose` | Extracts scheme, authority, and path control fields from a `BhttpRequest` |
| `scan_supported_ohttp_sym_suite` | `http/codec_internal.goose` | Selects the first supported `(kdf_id, aead_id)` pair from an OHTTP key config |
| `validate_bhttp_decoded_control` | `http/codec_internal.goose` | Validates decoded BHTTP method, scheme, authority, and path control fields |
| `verify_single_digest_entry` | `http/codec_internal.goose` | Verifies one SF Binary dictionary entry against payload bytes via `check_digest_match` |
| `accept_encoding_has_token` | `http/compression_dict.goose` | Checks whether an `Accept-Encoding` header list contains `target_token` |
| `format_available_dictionary_header` | `http/compression_dict.goose` | Formats a 32-byte SHA-256 hash as an SFV `:base64:` byte sequence |
| `format_dictionary_id_header` | `http/compression_dict.goose` | Formats an escaped ASCII `Dictionary-ID` SF string with rollback on overflow |
| `url_path_matches_pattern` | `http/compression_dict.goose` | Matches a URL path against an RFC 9842 URLPattern (`*` and `:param` segments) |
| `append_casper_bit` | `http/ext_internal.goose` | Shifts one bit into the current byte buffer for CASPER Golomb-Rice encoding |
| `compute_casper_key` | `http/ext_internal.goose` | Computes a truncated FNV-1a fingerprint for a `(path, etag)` CASPER entry |
| `decode_casper_golomb_step` | `http/ext_internal.goose` | Decodes one Golomb-Rice delta value from a CASPER bitstream |
| `find_casper_key_slot` | `http/ext_internal.goose` | Binary-searches sorted `CasperSet.keys`, returning `(insert_idx, found)` |
| `find_link_entry_end` | `http/ext_internal.goose` | Finds the comma terminator of a `Link` header element outside quotes and angles |
| `find_origin_entry_idx` | `http/ext_internal.goose` | Finds a valid `AltSvcCache` entry index for `origin`, or `-1` |
| `format_single_early_hint_link` | `http/ext_internal.goose` | Formats one validated `EarlyHintLink` as a `Link: <uri>; ...` header line |
| `insert_new_altsvc_entry` | `http/ext_internal.goose` | Inserts a new `AltSvcOriginEntry` into `AltSvcCache`, evicting the oldest if full |
| `is_valid_altsvc_host` | `http/ext_internal.goose` | Validates an Alt-Svc authority host (bracketed IPv6 or RFC 3986 reg-name) |
| `parse_named_cache_control` | `http/ext_internal.goose` | Parses a named RFC 9213 targeted cache header as an SF dictionary |
| `parse_single_altsvc_entry` | `http/ext_internal.goose` | Parses one `proto=authority[; params]` Alt-Svc entry (RFC 7838) |
| `parse_single_link` | `http/ext_internal.goose` | Parses one RFC 8288 `<URI>; params` entry into `EarlyHintLink` |
| `read_next_altsvc_entry` | `http/ext_internal.goose` | Reads the next unquoted comma-delimited Alt-Svc entry and trailing rest |
| `update_altsvc_entry` | `http/ext_internal.goose` | Replaces endpoints on an `AltSvcOriginEntry` and clears expired failure state |
| `add_header` | `http/headers.goose` | Sets Bloom filter bits for a header name in `HeaderBloomFilter` |
| `classify_well_known_header` | `http/headers.goose` | Maps a header name slice to a `WellKnownHeader` enum variant |
| `classify_well_known_slot` | `http/headers.goose` | Maps a header name slice directly to its 0..63 `inline_slots` index |
| `entry_name` | `http/headers.goose` | Returns the stack `raw_buf` name slice for a `HeaderEntry` |
| `entry_value` | `http/headers.goose` | Returns the stack `raw_buf` value slice for a `HeaderEntry` |
| `find_header` | `http/headers.goose` | Returns the first header value matching `name` in `HeaderMap`, or empty |
| `find_line_end_idx` | `http/headers.goose` | Scans `raw[start..]` for the first CR or LF byte using 64-bit SWAR |
| `handle_obs_fold_arena` | `http/headers.goose` | Appends a validated `obs-fold` continuation line to a stack or spill entry |
| `insert_header` | `http/headers.goose` | Replaces or inserts a header in `HeaderMap` with zero extra flags |
| `is_empty` | `http/headers.goose` | Returns true when all 256 bits of `HeaderBloomFilter` are zero |
| `is_heuristic_sensitive_header` | `http/headers.goose` | Checks whether a header name carries credentials, cookies, or signature state |
| `is_ok` | `http/headers.goose` | Checks success status (`HeaderParseError`, `MultipartError`, or `RangeError`) |
| `might_have_header` | `http/headers.goose` | Queries the 256-bit `HeaderBloomFilter` for a header name |
| `next_header_value` | `http/headers.goose` | Iterates duplicate header values via intrusive `next_idx` chains |
| `resolve_entry_name_buf` | `http/headers.goose` | Slices an entry name from `stack_raw` or `spill_raw` based on `entry.reserved` |
| `resolve_entry_value_buf` | `http/headers.goose` | Slices an entry value from `stack_raw` or `spill_raw` based on `entry.reserved` |
| `sanitize_header_bytes` | `http/headers.goose` | Appends bytes to `out` omitting CR, LF, and NUL, clamped to `out.cap` |
| `sanitize_untrusted_for_error` | `http/headers.goose` | Replaces controls, non-printable bytes, backslash, and quotes with `?` |
| `shift_raw_buf_left` | `http/headers.goose` | Compacts `HeaderMap.raw_buf` left while keeping entry name/value offsets valid |
| `slot_to_well_known` | `http/headers.goose` | Maps a 0..63 `inline_slots` index back to its `WellKnownHeader` variant |
| `try_merge_with_headers_304` | `http/headers.goose` | Merges `304` headers into `HeaderMap`, rolling back on capacity overflow |
| `try_set_header` | `http/headers.goose` | Validates and sets a header (overloaded on `HeaderMap`, `Request`, `Response`) |
| `validate_header_framing_conflicts` | `http/headers.goose` | Checks `Host`, `Content-Length`, and `Transfer-Encoding` conflicts on `HeaderMap` |
| `validate_header_framing_conflicts_spill` | `http/headers.goose` | Checks `Host`, `Content-Length`, and `Transfer-Encoding` conflicts with spill arena |
| `validate_host_header_conflict` | `http/headers.goose` | Rejects duplicate or malformed `Host` headers (RFC 9112 Section 7.2) |
| `well_known_to_slot` | `http/headers.goose` | Maps a `WellKnownHeader` variant to its 0..63 `inline_slots` index |
| `is_chunk_overhead_excessive` | `http/headers/chunked.goose` | Detects chunked streams with >=100 KiB and >75% framing overhead |
| `parse_chunk_ext_quoted_val` | `http/headers/chunked.goose` | Advances `cursor` past a quoted chunk-extension value with escape handling |
| `chunk_fsm_feed` | `http/headers/chunked_fsm.goose` | Advances the 64-bit FSM chunked decoder over incoming bytes without allocation |
| `append_folded_header_values` | `http/headers/internal.goose` | Joins duplicate header values with `"; "` (for `Cookie`) or `", "` |
| `bloom_hash` | `http/headers/internal.goose` | Computes keyed SipHash-1-3 over ASCII-lowercased header names |
| `can_insert_header` | `http/headers/internal.goose` | Checks whether `HeaderMap` has room to insert or replace `(name, value)` |
| `connection_val_has_token` | `http/headers/internal.goose` | Checks comma-separated `Connection` header membership case-insensitively |
| `find_entry_in_entries` | `http/headers/internal.goose` | Scans a `HeaderEntry` slice by name hash and case-folded name |
| `find_first_header_index` | `http/headers/internal.goose` | Finds the first `HeaderMap` entry index matching `name` via slots or scan |
| `link_header_entry_by_slot` | `http/headers/internal.goose` | Links a new `HeaderEntry` using its precomputed 0..63 `inline_slots` index |
| `needs_header_byte_sanitization` | `http/headers/internal.goose` | Checks whether a slice contains CR, LF, or NUL bytes |
| `parse_headers_body_validated` | `http/headers/internal.goose` | Parses a pre-validated NUL-free HTTP/1.x header block into `HeaderMap` |
| `parse_http_status_line` | `http/headers/internal.goose` | Parses an HTTP/1.x (or `"ICY "` in compat mode) status line |
| `parse_overflow_headers_loop` | `http/headers/internal.goose` | Loops over header lines, writing into `HeaderMap` or `OverflowArena` |
| `rebuild_inline_slots_and_chains` | `http/headers/internal.goose` | Rebuilds `HeaderMap.inline_slots` and duplicate `next_idx` chains |
| `set_header_sanitized` | `http/headers/internal.goose` | Strips CR, LF, and NUL from name and value before calling `set_or_replace` |
| `should_update_header_304` | `http/headers/internal.goose` | Excludes cookies, auth challenges, security, and hop-by-hop headers on `304` |
| `skip_single_preamble_empty_line` | `http/headers/internal.goose` | Returns byte length of one leading CRLF (2) or LF (1) preamble line |
| `try_overwrite_single_header_in_place` | `http/headers/internal.goose` | Overwrites a unique stack-resident header entry inside `raw_buf` in place |
| `advance_crlf` | `http/headers/lexical.goose` | Advances `cursor` past CRLF (or bare LF when enabled) at `line_end` |
| `hash_header_name` | `http/headers/lexical.goose` | Computes a case-folded 32-bit FNV-1a hash of a header name |
| `is_valid_header_name` | `http/headers/lexical.goose` | Validates HTTP/1.x header field names (length 1..8192 and token syntax) |
| `is_valid_header_name_h2` | `http/headers/lexical.goose` | Validates lowercase HTTP/2 and HTTP/3 field and pseudo-header names |
| `is_valid_header_value` | `http/headers/lexical.goose` | Checks every byte of a field value against `HEADER_VAL_LUT` |
| `is_valid_header_value_byte` | `http/headers/lexical.goose` | Checks one byte against `HEADER_VAL_LUT` |
| `is_valid_token_swar` | `http/headers/lexical.goose` | Validates an HTTP token in 8-byte SWAR chunks using `TCHAR_LUT` |
| `is_zero_qvalue` | `http/headers/lexical.goose` | Checks whether a parameter string contains `;q=0` or `;q=0.000` |
| `scan_hdr_val_and_comma` | `http/headers/lexical.goose` | Validates header field-value bytes and reports whether a comma appeared |
| `scan_tchar_prefix_len` | `http/headers/lexical.goose` | Returns the length of the leading RFC 9110 `tchar` prefix of a slice |
| `swar_to_lower_64` | `http/headers/lexical.goose` | Lowercases 8 ASCII bytes in parallel inside a `u64` word |
| `validate_content_length_value` | `http/headers/lexical.goose` | Validates single or identical comma-separated `Content-Length` values |
| `validate_transfer_encoding_value` | `http/headers/lexical.goose` | Validates `Transfer-Encoding` list with `chunked` appearing once at the end |
| `header_id_to_bit` | `http/headers/perfect_hash.goose` | Maps a `KnownHeaderId` variant to a 32-bit presence mask bit |
| `identify_known_header` | `http/headers/perfect_hash.goose` | Classifies hot-path header names via `(len, lower(name[0]))` dispatch |
| `append_to_entry_chain` | `http/headers/wire_internal.goose` | Appends a duplicate entry index onto an existing intrusive `next_idx` chain |
| `consume_chunk_data` | `http/headers/wire_internal.goose` | Copies `chunk_size` bytes plus trailing CRLF into `out_body` with cap checks |
| `find_significant_hex_start` | `http/headers/wire_internal.goose` | Skips leading `'0'` digits in a chunk-size hex prefix |
| `h1_read_le_u32` | `http/headers/wire_internal.goose` | Reads a little-endian `u32` at offset 0 of a slice |
| `h1_read_le_u64` | `http/headers/wire_internal.goose` | Reads a little-endian `u64` at offset 0 of a slice |
| `handle_obs_fold` | `http/headers/wire_internal.goose` | Validates and applies an `obs-fold` continuation line (stack or arena) |
| `has_embedded_nulls` | `http/headers/wire_internal.goose` | Checks whether a slice contains a `0x00` byte |
| `has_no_comma_fold` | `http/headers/wire_internal.goose` | Checks `HEADER_FLAG_NO_COMMA_FOLD` on a `HeaderEntry` |
| `is_line_whitespace_only` | `http/headers/wire_internal.goose` | Checks whether a line contains only SP and HTAB bytes |
| `is_valid_rfc9110_quoted_string` | `http/headers/wire_internal.goose` | Validates RFC 9110 `qdtext` and backslash `quoted-pair` escapes |
| `link_header_entry` | `http/headers/wire_internal.goose` | Links a new `HeaderEntry` into `inline_slots` or duplicate `next_idx` chains |
| `parse_chunk_ext_param` | `http/headers/wire_internal.goose` | Parses one `;name[=val]` chunk extension parameter transactionally |
| `parse_cl_digits` | `http/headers/wire_internal.goose` | Parses a non-negative `Content-Length` integer fitting in `i64` |
| `parse_hex_chunk_value` | `http/headers/wire_internal.goose` | Parses hex chunk-size digits into a `u64` size value |
| `scan_hex_digits` | `http/headers/wire_internal.goose` | Advances `cursor` across contiguous ASCII hex digits |
| `skip_bws` | `http/headers/wire_internal.goose` | Advances `cursor` across SP and HTAB bad whitespace bytes |
| `validate_chunk_size_line_chars` | `http/headers/wire_internal.goose` | Validates length (1..1024) and allowed bytes on a chunk-size line |
| `validate_folded_framing` | `http/headers/wire_internal.goose` | Rejects obs-folded `Host` and revalidates folded `Content-Length` values |
| `well_known_header_flags` | `http/headers/wire_internal.goose` | Returns default header flags for a `WellKnownHeader` or security prefix |
| `well_known_header_hash` | `http/headers/wire_internal.goose` | Returns the cached FNV-1a hash for a `WellKnownHeader` or hashes `name` |
| `well_known_header_name` | `http/headers/wire_internal.goose` | Returns the canonical lowercase wire name for a `WellKnownHeader` |
| `apply_hsts_directive` | `http/hsts_nvs_internal.goose` | Applies one parsed `Strict-Transport-Security` directive to `HstsDirective` |
| `entry_matches_hsts` | `http/hsts_nvs_internal.goose` | Checks validity, expiry, exact host, or subdomain match on an `HstsEntry` |
| `find_authority_end` | `http/hsts_nvs_internal.goose` | Finds the end of the authority component after `http://` |
| `find_hsts_entry_index` | `http/hsts_nvs_internal.goose` | Finds an `HstsCache` entry index for `hostname` using lowercase FNV-1a hash |
| `format_hsts_cache_line` | `http/hsts_nvs_internal.goose` | Formats one `HstsEntry` as a tab-separated persistence line |
| `hsts_hash_host_lower` | `http/hsts_nvs_internal.goose` | Computes a lowercase 32-bit FNV-1a hash of a hostname |
| `is_localhost_hsts_exempt` | `http/hsts_nvs_internal.goose` | Exempts `localhost` and `*.localhost` from HSTS upgrades |
| `is_static_preloaded_host` | `http/hsts_nvs_internal.goose` | Checks hostname membership in static preloaded TLDs and properties |
| `is_valid_hsts_hostname` | `http/hsts_nvs_internal.goose` | Validates non-IP DNS hostname syntax (1..256 B) for HSTS storage |
| `parse_hsts_cache_line` | `http/hsts_nvs_internal.goose` | Parses a tab-separated HSTS cache persistence line into `HstsEntry` |
| `parse_nvs_dict_member` | `http/hsts_nvs_internal.goose` | Parses one RFC 9651 `No-Vary-Search` dictionary member into parse state |
| `split_authority_components` | `http/hsts_nvs_internal.goose` | Splits an authority into `(userinfo, host, port)` with IPv6 bracket support |
| `store_hsts_entry` | `http/hsts_nvs_internal.goose` | Compacts if needed and appends an `HstsEntry` and hostname into `HstsCache` |
| `try_normalize_query_for_cache` | `http/hsts_nvs_internal.goose` | Filters ignored NVS query params and sorts keys when order does not matter |
| `upsert_hsts_entry` | `http/hsts_nvs_internal.goose` | Updates an existing `HstsEntry` in place or stores a new entry |
| `append_multipart_range_part` | `http/internal.goose` | Appends one `multipart/byteranges` part header and payload slice |
| `coalesce_normalized_ranges` | `http/internal.goose` | Sorts and merges overlapping or adjacent `NormalizedRange` intervals |
| `epilogue_bytes_after_closing` | `http/internal.goose` | Computes trailing CRLF/LF bytes immediately following a closing `--` marker |
| `find_initial_boundary` | `http/internal.goose` | Finds the first line-aligned multipart boundary within `max_preamble_bytes` |
| `find_next_boundary_delim` | `http/internal.goose` | Scans for the next multipart boundary delimiter using Boyer-Moore-Horspool |
| `is_closing_boundary_at` | `http/internal.goose` | Checks whether `--` followed by optional LWS and EOL or EOF starts at `cursor` |
| `normalize_range_spec` | `http/internal.goose` | Converts a `RangeSpec` into clamped `[start, end_pos]` bounds for `resource_len` |
| `parse_multipart_part` | `http/internal.goose` | Parses one multipart part's headers and body slice transactionally |
| `parse_range_spec_list` | `http/internal.goose` | Parses a comma-separated byte-range specification list into `RangeSpec[..32]` |
| `populate_part_metadata` | `http/internal.goose` | Extracts `name`, `filename`, and `Content-Type` from multipart part headers |
| `resolve_part_header_end` | `http/internal.goose` | Finds the CRLFCRLF or LFLF separator ending multipart part headers |
| `validate_range_set_bounds` | `http/internal.goose` | Verifies every `NormalizedRange` stays ordered and within `resource_len` |
| `validate_raw_boundary_chars` | `http/internal.goose` | Validates RFC 2046 Section 5.1.1 boundary length, characters, and trailing space |
| `arr_tag` | `http/json_codec.goose` | Returns `ByteBufTag` or `ElemArrTag<E>` for slice-kind overload dispatch |
| `check_json_number_token_len` | `http/json_codec.goose` | Checks that the JSON number token at `r.pos` stays within length bounds |
| `decode_json_field_val` | `http/json_codec.goose` | Dispatches JSON field decoding to `dst.json_decode(r)` via UFCS |
| `decode_json_struct` | `http/json_codec.goose` | Decodes a JSON object into a struct via `const for` with duplicate-key checks |
| `encode_json_field_val` | `http/json_codec.goose` | Dispatches JSON field encoding to `v.json_encode(out)` via UFCS |
| `encode_json_struct` | `http/json_codec.goose` | Serializes a struct via `const for`, omitting absent `core::Opt<T>` fields |
| `ensure_json_document_valid` | `http/json_codec.goose` | Prevalidates `r.text` at `r.pos == 0` or the active value at `r.pos > 0` |
| `ensure_json_key_table_buckets` | `http/json_codec.goose` | Initializes or doubles the open-addressed hash table buckets in `JsonKeyTable` |
| `ensure_json_key_table_seed` | `http/json_codec.goose` | Seeds `JsonKeyTable` SipHash keys from CSPRNG with `clock_ns()` fallback |
| `format_query_field_val` | `http/json_codec.goose` | Dispatches query formatting to `val.query_format(out)` via UFCS |
| `hash_json_key_keyed` | `http/json_codec.goose` | Computes a keyed SipHash over a JSON object member key |
| `is_omitted_json_field` | `http/json_codec.goose` | Default omission hook returning `false` for non-optional JSON fields |
| `is_omitted_query_field` | `http/json_codec.goose` | Default omission hook returning `false` for non-optional query fields |
| `json_decode` | `http/json_codec.goose` | Overloaded JSON decoders for scalars, strings, arrays, and structs |
| `json_encode` | `http/json_codec.goose` | Overloaded JSON encoders for scalars, strings, arrays, and structs |
| `json_obj_begin` | `http/json_codec.goose` | Consumes `{` and detects empty `{}` objects on `json::Reader` |
| `json_obj_next_or_end` | `http/json_codec.goose` | Consumes `,` (more members) or `}` (end of object) on `json::Reader` |
| `json_obj_read_key` | `http/json_codec.goose` | Validates and reads a JSON object key followed by `:` |
| `match_json_word` | `http/json_codec.goose` | Matches a literal JSON keyword (`true`, `false`, `null`) at `r.pos` |
| `parse_query_field_val` | `http/json_codec.goose` | Dispatches query value parsing to `dst.query_parse(raw)` via UFCS |
| `peek_json_byte` | `http/json_codec.goose` | Skips JSON whitespace and returns the next byte without consuming it |
| `prevalidate_json_document` | `http/json_codec.goose` | Checks JSON depth (<= 64), number length (<= 128), and UTF-8/surrogate hygiene |
| `query_bind_field` | `http/json_codec.goose` | Looks up a named query parameter and parses it into `dst` |
| `query_format` | `http/json_codec.goose` | Overloaded query string value formatters for integers, bools, and strings |
| `query_parse` | `http/json_codec.goose` | Overloaded query string value parsers for integers, bools, and buffers |
| `read_json_bool` | `http/json_codec.goose` | Reads a JSON `true` or `false` token from `json::Reader` |
| `read_json_int` | `http/json_codec.goose` | Reads a JSON integer token from `json::Reader` |
| `read_json_number` | `http/json_codec.goose` | Reads a JSON floating-point or integer token from `json::Reader` |
| `record_unique_json_key` | `http/json_codec.goose` | Inserts a JSON key into `JsonKeyTable`, returning `false` on duplicate |
| `skip_json_value_strict` | `http/json_codec.goose` | Skips any JSON value while enforcing string and number validation |
| `skip_json_ws` | `http/json_codec.goose` | Advances past JSON whitespace bytes (`SP`, `HT`, `CR`, `LF`) |
| `validate_next_json_string_token` | `http/json_codec.goose` | Validates that the next JSON token at `r.pos` is a well-formed string |
| `bind_json_member` | `http/message_internal.goose` | Routes a decoded JSON member to its matching JSON-body struct field only |
| `classify_response_presence_bit` | `http/message_internal.goose` | Maps common response header names to `RES_PRESENCE_*` bit flags |
| `decode_single_dict_encoding` | `http/message_internal.goose` | Decodes one `dcz` or `dcb` Content-Encoding layer with an output size cap |
| `decode_single_standard_encoding` | `http/message_internal.goose` | Decodes one `identity`/`zstd`/`gzip`/`br`/`deflate` layer with a size cap |
| `decode_token_or_quoted_param` | `http/message_internal.goose` | Decodes an RFC 9110 parameter token or quoted-string into `out` |
| `dict_entry_matches_response_origin` | `http/message_internal.goose` | Checks TTL and response-origin match for dictionary decompression |
| `error_stage_to_kind` | `http/message_internal.goose` | Maps a string error stage name to an `ErrorKind` variant |
| `extract_bearer_token` | `http/message_internal.goose` | Extracts a non-empty CTL-free token after the `"Bearer "` prefix |
| `extract_request_path` | `http/message_internal.goose` | Extracts the zero-copy path slice from an origin-form or absolute URL |
| `find_raw_cookie_value` | `http/message_internal.goose` | Finds a named cookie value in a `Cookie` header, stripping optional quotes |
| `is_unsafe_uri_scheme` | `http/message_internal.goose` | Flags control bytes and `javascript:`, `data:`, or `vbscript:` URIs |
| `is_valid_coding_token` | `http/message_internal.goose` | Checks non-empty HTTP `tchar` syntax for a content-coding token |
| `normalize_field_to_header_name` | `http/message_internal.goose` | Converts a `snake_case` field name to lowercase hyphenated header syntax |
| `parse_http_version` | `http/message_internal.goose` | Maps wire HTTP version strings and ALPN names to `HttpVersion` |
| `parse_media_parameters` | `http/message_internal.goose` | Parses semicolon-separated RFC 9110 media-type parameters into `MediaType` |
| `parse_problem_core_fields` | `http/message_internal.goose` | Parses `status` and `type` members for RFC 9457 `ProblemDetails` |
| `parse_problem_descriptive_fields` | `http/message_internal.goose` | Parses `title`, `detail`, and `instance` members for `ProblemDetails` |
| `record_field_error` | `http/message_internal.goose` | Appends a sanitized `FieldValidationError` to `ValidationProblem` |
| `sync_request_header_presence` | `http/message_internal.goose` | Updates `Request` header presence bits after modifying a header |
| `vary_list_contains_token` | `http/message_internal.goose` | Checks comma-separated `Vary` list membership case-insensitively |
| `append_escaped_status_quoted` | `http/meta_internal.goose` | Appends a quoted, escaped RFC 9211/9209 status string rejecting CTL bytes |
| `append_quoted_node` | `http/meta_internal.goose` | Appends an RFC 7239 node/host, quoting non-`tchar` bytes with rollback |
| `append_status_target_name` | `http/meta_internal.goose` | Appends a status target name as a bare token or escaped quoted string |
| `apply_cache_status_param` | `http/meta_internal.goose` | Applies one parsed `Cache-Status` parameter onto `CacheStatusEntry` |
| `apply_forwarded_param` | `http/meta_internal.goose` | Applies one unique `Forwarded` parameter onto `ForwardedElement` |
| `apply_proxy_status_param` | `http/meta_internal.goose` | Applies one parsed `Proxy-Status` parameter onto `ProxyStatusEntry` |
| `copy_valid_timing_desc` | `http/meta_internal.goose` | Copies a `Server-Timing` description omitting CR/LF/NUL and rejecting CTLs |
| `find_tracestate_entry_bounds` | `http/meta_internal.goose` | Finds the first `=` and `,` delimiters of a `tracestate` list member |
| `format_cache_status_flags` | `http/meta_internal.goose` | Appends `; hit`, `; stored`, and flag parameters for `Cache-Status` |
| `format_cache_status_meta` | `http/meta_internal.goose` | Appends `; fwd=...` and metadata parameters for `Cache-Status` |
| `has_security_txt_ctl` | `http/meta_internal.goose` | Checks whether a `security.txt` value contains ASCII control characters |
| `hex_val` | `http/meta_internal.goose` | Converts one lowercase ASCII hex digit to `0..15`, or `-1` |
| `is_safe_status_token` | `http/meta_internal.goose` | Checks whether a status diagnostic field fits as an unquoted token |
| `is_valid_forwarded_proto` | `http/meta_internal.goose` | Validates an RFC 7239 `proto` URI scheme token |
| `is_valid_tracestate_key` | `http/meta_internal.goose` | Validates W3C `tracestate` simple and multi-tenant vendor keys |
| `parse_security_txt_line` | `http/meta_internal.goose` | Parses one RFC 9116 `security.txt` line into `SecurityTxt` |
| `read_status_param` | `http/meta_internal.goose` | Reads one `;key[=value]` diagnostic parameter and reports whether quoted |
| `read_status_target_name_into` | `http/meta_internal.goose` | Reads and unescapes a `Cache-Status` or `Proxy-Status` target name |
| `skip_status_list_delims` | `http/meta_internal.goose` | Skips leading SP, HTAB, and comma delimiters between status entries |
| `urgency_to_ascii` | `http/meta_internal.goose` | Converts HTTP Priority urgency `0..7` to its ASCII digit byte |
| `validate_mandatory_security_fields` | `http/meta_internal.goose` | Checks required `Contact`, `Expires`, and expiry status on `SecurityTxt` |
| `has_param` | `http/mime.goose` | Checks case-insensitive parameter presence on `MediaType` |
| `param` | `http/mime.goose` | Returns the first case-insensitive parameter value on `MediaType`, or empty |
| `strict_unquote` | `http/mime.goose` | Unquotes an RFC 9110 quoted-string rejecting bad escapes and CTL bytes |
| `bmh_find` | `http/multipart.goose` | Searches `haystack` for `needle` using a Boyer-Moore-Horspool shift table |
| `format_content_range` | `http/multipart.goose` | Formats a `Content-Range: bytes ...` value with rollback on overflow |
| `parse_i64_slice` | `http/multipart.goose` | Parses a non-negative decimal slice fitting in `i64` |
| `are_urls_nvs_equivalent` | `http/novarysearch.goose` | Checks whether two URLs match under a `NoVarySearch` policy |
| `check_field` | `http/problem.goose` | Records a `FieldValidationError` on `ValidationProblem` when `ok` is `false` |
| `clear_request_body_buffers` | `http/request.goose` | Zeroizes secret request body buffers before clearing `body` and `rewind_buf` |
| `extract_request_query` | `http/request.goose` | Extracts the query slice (without `?` or `#fragment`) from a request URL |
| `header` | `http/request.goose` | Returns a header value by name (overloaded on `Request` and `Response`) |
| `append_vary` | `http/response.goose` | Validates and appends a deduplicated token to a `Response` `Vary` header |
| `find_matching_dict_entry` | `http/response.goose` | Finds a `DictionaryCache` index matching hash (constant-time) and origin |
| `make_error` | `http/response.goose` | Builds an `Error` struct inferring `ErrorKind` from `stage` if unset |
| `update_response_presence` | `http/response.goose` | Sets the `Response.presence_mask` bit corresponding to header `name` |
| `encode_field_unredacted_val` | `http/secret.goose` | Dispatches unredacted JSON field encoding via UFCS |
| `encode_json_field_unredacted` | `http/secret.goose` | Fallback unredacted JSON encoder delegating to `json_encode` |
| `zeroize_if_secret` | `http/secret.goose` | No-op fallback and `core::Secret` array overloads for struct zeroization |
| `parse_sfv_key` | `http/sfv.goose` | Parses an RFC 8941 dictionary key into `u8[..64]`, advancing `cursor` |
| `serialize_sfv_decimal` | `http/sfv.goose` | Serializes a milli-scaled integer as an RFC 8941 Decimal with rollback |
| `sf_parse_inner_list` | `http/sfv.goose` | Parses an SF inner list into `SfDictEntry.inner_items` |
| `sf_serialize_dict` | `http/sfv.goose` | Serializes an `SfDictEntry` slice as an RFC 8941 Dictionary |
| `sf_serialize_inner_list_body` | `http/sfv.goose` | Serializes an `SfItem` slice enclosed in parentheses with SP delimiters |
| `sf_serialize_list` | `http/sfv.goose` | Serializes an `SfParameterizedItem` slice as an RFC 8941 List |
| `sf_unescape_string` | `http/sfv.goose` | Unescapes an SF String body (`\"` and `\\`) with rollback on failure |
| `alloc_sf_list_slot` | `http/sfv_sig_internal.goose` | Appends and returns an empty `SfParameterizedItem` slot in place |
| `find_or_alloc_sf_dict_slot` | `http/sfv_sig_internal.goose` | Finds an existing `SfDictEntry` slot by key or appends a new slot |
| `is_valid_sf_base64` | `http/sfv_sig_internal.goose` | Validates RFC 8941 Base64 length, alphabet, and trailing `=` padding |
| `is_valid_sf_key` | `http/sfv_sig_internal.goose` | Validates RFC 8941 dictionary and parameter key character syntax |
| `is_valid_sf_token` | `http/sfv_sig_internal.goose` | Validates RFC 8941 token leading byte and `tchar`/`:`/`/` syntax |
| `sf_decode_byte_sequence` | `http/sfv_sig_internal.goose` | Decodes an `SfType.Binary` Base64 payload into `out` with rollback |
| `sf_decode_pct_hex` | `http/sfv_sig_internal.goose` | Decodes two lowercase percent-encoded hex digits via `SF_LC_HEX_LUT` |
| `sf_parse_bare_item` | `http/sfv_sig_internal.goose` | Dispatches parsing of any RFC 8941/9651 bare item at `pos` |
| `sf_parse_dict_entry_value` | `http/sfv_sig_internal.goose` | Parses an SF dictionary member value (inner list or item) and parameters |
| `sf_parse_inner_list_items` | `http/sfv_sig_internal.goose` | Parses items and per-item parameters inside an SF inner list |
| `sf_parse_key` | `http/sfv_sig_internal.goose` | Parses an SF key slice starting at `pos`, returning `(key, next_pos, ok)` |
| `sf_parse_parameters` | `http/sfv_sig_internal.goose` | Parses `;key[=val]` SF parameters into `SfParameter[..8]` |
| `sf_parse_single_list_entry` | `http/sfv_sig_internal.goose` | Parses one SF list entry (bare item or inner list) and its parameters |
| `sf_parse_string` | `http/sfv_sig_internal.goose` | Parses a double-quoted SF String validating escape sequences |
| `sf_reset_item` | `http/sfv_sig_internal.goose` | Clears an `SfItem` in place without constructing a zeroed stack copy |
| `sf_skip_sp` | `http/sfv_sig_internal.goose` | Advances past ASCII space (`0x20`) bytes starting at `pos` |
| `sf_skip_ws` | `http/sfv_sig_internal.goose` | Advances past linear whitespace (`SP`, `HTAB`) starting at `pos` |
| `sf_step_utf8_dfa` | `http/sfv_sig_internal.goose` | Advances the UTF-8 validation DFA by one byte |
| `validate_display_string` | `http/sfv_sig_internal.goose` | Validates percent-encoded UTF-8 RFC 9651 Display String syntax |
| `parse_sfv_bare_item` | `http/sfv_wire_internal.goose` | Parses a bare item into `SfvBareItem`, advancing `cursor` |
| `parse_sfv_dict_entry_member` | `http/sfv_wire_internal.goose` | Parses an `SfvMember` dictionary value (or `?1` default) and parameters |
| `parse_sfv_inner_list` | `http/sfv_wire_internal.goose` | Parses an RFC 8941 inner list and its parameters into `SfvMember` |
| `parse_sfv_member_item` | `http/sfv_wire_internal.goose` | Parses one `SfvMember` bare item and its parameters |
| `parse_sfv_parameters` | `http/sfv_wire_internal.goose` | Parses RFC 8941 parameters into `SfvParam[..16]` with rollback on error |
| `sf_serialize_item_params` | `http/sfv_wire_internal.goose` | Serializes an `SfItemParam` slice as `;key[=val]` with rollback |
| `sfv_advance_comma` | `http/sfv_wire_internal.goose` | Advances across OWS and an optional comma separator between SFV members |
| `skip_sfv_parameters` | `http/sfv_wire_internal.goose` | Validates and skips SF parameters without storing them, rolling back on error |
| `upsert_sfv_dict_entry` | `http/sfv_wire_internal.goose` | Updates an existing `SfvDictEntry` by key or appends a new entry |
| `attach_request_signature_headers` | `http/sig_internal.goose` | Formats and attaches `Signature-Input` and `Signature` headers to `Request` |
| `attach_response_signature_headers` | `http/sig_internal.goose` | Formats and attaches `Signature-Input` and `Signature` headers to `Response` |
| `build_response_signature_base` | `http/sig_internal.goose` | Formats `@signature-params` and builds a response RFC 9421 signature base |
| `build_response_signature_base_from_params_line` | `http/sig_internal.goose` | Builds a response signature base from components and a params line |
| `build_signature_base_from_params_line` | `http/sig_internal.goose` | Builds a request signature base from components and a params line |
| `compute_rsa_raw_signature` | `http/sig_internal.goose` | Computes a raw RSA-PSS or RSA-v1.5 signature over `sig_base` |
| `find_verified_sig_params_line` | `http/sig_internal.goose` | Matches label, components, and wire params in `Signature-Input` |
| `format_signature_params` | `http/sig_internal.goose` | Formats the RFC 9421 `@signature-params` inner list and parameters |
| `has_nonzero_bytes` | `http/sig_internal.goose` | Checks whether a byte slice contains at least one non-zero byte |
| `is_valid_rsa_modulus_2048` | `http/sig_internal.goose` | Checks RSA modulus length (256..512 B) and high bit set |
| `match_wire_component_params` | `http/sig_internal.goose` | Matches wire `SfItemParam` flags against a parsed `SigComponentSpec` |
| `parse_sig_component_spec` | `http/sig_internal.goose` | Parses an RFC 9421 component identifier and params into `SigComponentSpec` |
| `resolve_sig_verify_now_sec` | `http/sig_internal.goose` | Resolves verification timestamp from explicit `now_sec` or wall clock |
| `sf_f64_to_milliths` | `http/sig_internal.goose` | Rounds an `f64` SF decimal value to milli-scaled `i64` |
| `validate_and_decode_signature_headers` | `http/sig_internal.goose` | Combines, validates, and Base64-decodes `Signature-Input` and `Signature` |
| `validate_sign_params_timestamps` | `http/sig_internal.goose` | Checks non-negative `created`, `expires`, `max_age_sec`, and ordering |
| `validate_signature_timestamps` | `http/sig_internal.goose` | Validates `SignatureParams` timestamp bounds against `now_sec` |
| `append_wire_sf_bare` | `http/signatures.goose` | Serializes a bare SF value (`String`, `Integer`, `Decimal`, `Token`, `Boolean`) |
| `extract_signature_value` | `http/signatures.goose` | Extracts the Base64 `SfType.Binary` entry for `label` from a `Signature` header |
| `matches_signature_component` | `http/signatures.goose` | Checks that an SF item matches an expected RFC 9421 component and params |
| `traceparent_is_sampled` | `http/trace.goose` | Checks `TRACE_FLAG_SAMPLED` on `Traceparent.trace_flags` |
| `encode_json_struct_unredacted` | `http/secret.goose` | Encodes struct fields as JSON without redacting secret wrappers |
| `zeroize_field_val` | `http/secret.goose` | Wipes secret bytes recursively inside a single struct field |
| `zeroize_struct_secrets` | `http/secret.goose` | Wipes secret fields recursively across a struct value |
