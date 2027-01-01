# Core Primitives (`core.goose`)

Foundational zero-allocation primitives for I/O buffering, cryptography,
compression, hashing, concurrency, time, and UFCS bridges.

Top-level sub-module aggregators (`core/io.goose`, `core/crypto.goose`,
`core/compress.goose`, `core/math.goose`, `core/time.goose`) and UFCS method
bridges (`core/ufcs.goose`, `core/ufcs_base.goose`) export into `wing_core`.

Namespace split: `core::` (`wing_core`) keeps I/O, compression, hashing, time,
constant-time crypto (`ct_eq_bytes`, `ct_eq_tag*`, `secure_zeroize_*`), and UFCS
bridges; `goose_core::` (`Lemon4ksan/goose-core@v0.1.3`) owns pure-Goose byte,
math, SWAR, JSON, UTF-8, and Slice-by-8 CRC32 primitives; `url::`
(`Lemon4ksan/goose-url@v0.1.0`) owns WHATWG URL, IDNA, NFC, PSL DAFSA, IP/CIDR,
and 3-tier SSRF primitives.

```goose
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;

namespace core = wing_core;

let host, port_str, has_port = goose_core::split_once_byte("example.com:8443", ':');
let port, ok = goose_core::parse_u32_dec(port_str);
let digest = core::sha256("hello");
```

## Submodules

### `core/ufcs_base.goose` & `core/ufcs.goose`: UFCS Bridges

Bridges `goose_core::*` and `url::*` slice/buffer/integer operations onto UFCS
receivers (`try_push`, `try_append`, `try_set`, `eq_ascii_fold`, `trim_lws`,
`split_once_byte`, `parse_*`, `format_*`, `compact_wire_buffer`,
`get_query_param_fast`, `has_query_param_fast`, `is_valid_base64*`,
`append_u*_be`).

`SliceSink` wraps a caller-owned `u8[:]` with the same writer methods as a
growable buffer, so generic encoders can write directly into fixed caller memory
and report bytes written.

```goose
struct SliceSink { .. }
fn new_slice_sink(buf: u8[:]) -> core::SliceSink
```

### `core/io/`: Zero-Copy Buffers & Cursors

```goose
// core/io/types.goose & core/io/ring.goose
enum IoError { .. }
enum PollInterest { None, Read, Write, ReadWrite }
enum PollTrigger { Level, Edge }
struct PollReadyEvent { .. }
struct DialTarget { .. }
const POLL_NONE: u32 = 0
const POLL_READ: u32 = 1 << 0
const POLL_WRITE: u32 = 1 << 1
const POLL_ERROR: u32 = 1 << 2
const POLL_HANGUP: u32 = 1 << 3
const POLL_TIMER: u32 = 1 << 4
const POLL_WAKE: u32 = 1 << 5
struct RingBuffer { .. }
fn new_ring_buffer(cap: i64 = 4096) -> RingBuffer
fn write(rb: RingBuffer&, data: const u8[:]) -> i64
fn read(rb: RingBuffer&, out: u8[:]) -> i64
fn peek(rb: const RingBuffer&, out: u8[:]) -> i64
fn discard(rb: RingBuffer&, n: i64) -> i64
fn read_slices(rb: const RingBuffer&) -> const u8[:], const u8[:]
fn write_slices(rb: RingBuffer&) -> u8[:], u8[:]
fn commit_written(rb: RingBuffer&, n: i64)
fn contiguous_readable(rb: const RingBuffer&) -> const u8[:]

// core/io/pipe.goose & core/io/cork.goose
struct PipeBuffer { .. }
struct CorkBuffer { .. }
fn new_pipe_buffer(cap: i64 = 65536) -> PipeBuffer
fn readable_slice(p: const PipeBuffer&) -> const u8[:]
fn compact_pipe(p: PipeBuffer&)
fn advance_to(p: PipeBuffer&, consumed: i64, examined: i64)
fn get_write_span(p: PipeBuffer&, min_size: i64) -> u8[:]
fn commit_write(p: PipeBuffer&, bytes_written: i64)
fn complete_pipe(p: PipeBuffer&, is_err: bool = false)
fn pipe_reset(p: PipeBuffer&)
fn new_cork_buffer() -> CorkBuffer
fn cork_pending(c: const CorkBuffer&) -> i64
fn cork_available(c: const CorkBuffer&) -> i64
fn cork_as_slice(c: const CorkBuffer&) -> const u8[:]
fn cork_write(c: CorkBuffer&, data: const u8[:]) -> i64
fn cork_write_exact(c: CorkBuffer&, data: const u8[:]) -> bool
fn cork_write_u8(c: CorkBuffer&, val: u8) -> bool
fn cork_write_u24_be(c: CorkBuffer&, val: u32) -> bool
fn cork_write_u32_be(c: CorkBuffer&, val: u32) -> bool
fn cork_consume(c: CorkBuffer&, n: i64)
fn cork_reset(c: CorkBuffer&)

// core/io/cursor.goose & core/io/vec.goose
struct ByteCursor { .. }
struct ByteBuilder { .. }
struct IoVec { .. }
struct IoVecArray { .. }
fn cursor_from(data: const u8[:]) -> ByteCursor
fn get_u8(c: ByteCursor&) -> u8, bool       fn get_u16(c: ByteCursor&) -> u16, bool
fn get_u24(c: ByteCursor&) -> u32, bool     fn get_u32(c: ByteCursor&) -> u32, bool
fn get_bytes(c: ByteCursor&, len: i64) -> const u8[:], bool
fn get_u8_length_prefixed(c: ByteCursor&) -> const u8[:], bool
fn get_u16_length_prefixed(c: ByteCursor&) -> const u8[:], bool
fn get_u24_length_prefixed(c: ByteCursor&) -> const u8[:], bool
fn builder_init(b: ByteBuilder&, max_cap: i64 = 65536)
fn put_u8(b: ByteBuilder&, v: u8) -> bool   fn put_u16(b: ByteBuilder&, v: u16) -> bool
fn put_u24(b: ByteBuilder&, v: u32) -> bool fn put_u32(b: ByteBuilder&, v: u32) -> bool
fn put_bytes(b: ByteBuilder&, data: const u8[:]) -> bool
fn start_u16_prefix(b: ByteBuilder&) -> i64, bool
fn finish_u16_prefix(b: ByteBuilder&, token: i64) -> bool
fn new_iovec_array() -> IoVecArray
fn iovec_push(arr: IoVecArray&, slice: const u8[:]) -> bool
fn iovec_get(arr: const IoVecArray&, idx: i64) -> const u8[:]
fn iovec_compact(arr: IoVecArray&)
fn iovec_consume(arr: IoVecArray&, bytes_sent: i64)

// core/io/page_ring.goose, core/io/page_mem.goose & core/io/spsc_ring.goose
struct PageRingBuffer { .. }
struct MmapFile { .. }
struct SpscRing { .. }
fn page_ring_init(rb: PageRingBuffer&, min_size: i64 = 65536) -> bool
fn page_ring_close(rb: PageRingBuffer&)
fn page_ring_available(rb: const PageRingBuffer&) -> i64
fn page_ring_peek(rb: const PageRingBuffer&, dst: u8[:]) -> i64
fn page_ring_discard(rb: PageRingBuffer&, n: i64)
fn page_ring_recv(rb: PageRingBuffer&, fd: i64) -> i64
fn mmap_file_open(m: MmapFile&, path: const u8[:]) -> bool
fn mmap_file_close(m: MmapFile&)
fn mmap_file_read(m: const MmapFile&, offset: i64, len: i64) -> const u8[:], bool
fn mmap_file_send(m: const MmapFile&, sock_fd: i64, offset: i64, count: i64) -> i64
fn spsc_init(min_capacity: u32) -> SpscRing, bool
fn spsc_close(ring: SpscRing&)
fn spsc_push(ring: const SpscRing&, val: u64) -> bool
fn spsc_pop(ring: const SpscRing&, out_val: u64&) -> bool
fn spsc_count(ring: const SpscRing&) -> u32
fn spsc_available(ring: const SpscRing&) -> u32

// core/io/reactor.goose & types.goose (Stream, Host Push/Completion, IoC Contract)
enum ConnectAddr { Tcp { host: const u8[:], port: u16 }, Unix { path: const u8[:] } }
enum ConnectStatus { Connected, InProgress, InvalidArgument, Failed }
enum LinkEventKind { Accepted, Connected, Data, Writable, Eof, Closed, Timer, Wake, Pump }
struct IoLink { raw: u64 = 0 }
struct WakeToken { owner: u16, gen: u16, slot: u32, stream_id: u32, req_seq: u32 }
struct LinkEvent { kind: LinkEventKind, link: IoLink, listener: IoLink, tag: u64, data: const u8[:], err: IoError, timer_id: u64, token: WakeToken }
struct IoDriverChain<First, Next> { first: First, next: Next }
fn stream_send<Io>(io: Io&, data: const u8[:]) -> i32
fn stream_recv<Io>(io: Io&, dst: u8[:], timeout_ms: u32 = 5000) -> i32
fn stream_close<Io>(io: Io&)
fn stream_try_send<Io>(io: Io&, data: const u8[:]) -> i32, IoError
fn stream_try_recv<Io>(io: Io&, dst: u8[:]) -> i32, IoError
fn reactor_dial<D>(dialer: D&, target: DialTarget) -> i64, IoError
fn reactor_register<R>(r: R&, fd: i32, tag: u64, interest: PollInterest, trigger: PollTrigger = PollTrigger.Level) -> bool
fn reactor_modify<R>(r: R&, fd: i32, tag: u64, interest: PollInterest, trigger: PollTrigger = PollTrigger.Level) -> bool
fn reactor_deregister<R>(r: R&, fd: i32) -> bool
fn reactor_add_timer<R>(r: R&, timer_id: u64, delay_ms: u64, tag: u64, periodic: bool = false, now_ns: u64 = 0) -> bool
fn reactor_cancel_timer<R>(r: R&, timer_id: u64) -> bool
fn reactor_wake<R>(r: R&, tag: u64) -> bool
fn reactor_poll<R>(r: R&, timeout_ms: i64, now_ns: u64, out_events: PollReadyEvent[..64]&) -> i32
fn host_listen<H>(host: H&, addr: ConnectAddr, owner: u16, tag: u64 = 0, backlog: i32 = 128) -> IoLink, IoError
fn host_connect<H>(host: H&, addr: ConnectAddr, owner: u16, tag: u64 = 0) -> IoLink, ConnectStatus
fn host_send<H>(host: H&, link: IoLink, data: const u8[:]) -> i32, IoError
fn host_set_rx_paused<H>(host: H&, link: IoLink, paused: bool) -> bool
fn host_shutdown_write<H>(host: H&, link: IoLink) -> bool
fn host_close<H>(host: H&, link: IoLink) -> bool
fn host_add_timer<H>(host: H&, timer_id: u64, delay_ms: u64, owner: u16, tag: u64, periodic: bool = false, now_ns: u64 = 0) -> bool
fn host_cancel_timer<H>(host: H&, timer_id: u64) -> bool
fn host_wake<H>(host: H&, token: WakeToken) -> bool
fn host_step<H, D>(host: H&, driver: D&, timeout_ms: i64, now_ns: u64) -> i32
fn chain_io_drivers<First, Next>(first: First, next: Next) -> IoDriverChain<First, Next>
```

Implements circular queues (`core/io/ring.goose`, `core/io/types.goose`),
zero-shim cross-framework UFCS stream, readiness, and host-owned push link
contracts (`core/io/reactor.goose`), producer/consumer pipes
(`core/io/pipe.goose`), write-combining frame coalescers (`core/io/cork.goose`),
network-order wire cursors and length-prefixed builders
(`core/io/cursor.goose`), scatter-gather vectors (`core/io/vec.goose`), OS
virtual-memory mirrored ring buffers (`core/io/page_ring.goose`), memory-mapped
files (`core/io/page_mem.goose`), and cache-aligned lock-free SPSC ring queues
(`core/io/spsc_ring.goose`). `ByteCursor` getters leave the cursor unchanged
when returning `false` on truncated input.

### `core/crypto/`: Constant-Time Cryptography

```goose
// core/crypto/ct.goose, core/crypto/csprng.goose & core/crypto/base64.goose
fn csprng_fill(dst: u8[:]) -> bool
fn csprng_u64() -> u64, bool
fn ct_select_u8(mask: u8, a: u8, b: u8) -> u8
fn ct_eq_bytes(a: const u8[:], b: const u8[:]) -> bool
fn ct_eq_tag16(a: const u8[16]&, b: const u8[16]&) -> bool
fn ct_eq_tag32(a: const u8[32]&, b: const u8[32]&) -> bool
fn ct_eq_tag48(a: const u8[48]&, b: const u8[48]&) -> bool
fn ct_copy_bytes(dst: u8[:], src: const u8[:])
fn ct_declassify_slice(buf: const u8[:])
fn ct_declassify_u8(val: u8) -> u8
fn secure_zeroize_32(buf: u8[32]&)          fn secure_zeroize_slice(buf: u8[:])
fn base64_encode<B>(src: const u8[:], out: B&)
fn base64_decode<B>(src: const u8[:], out: B&) -> bool
fn base64url_encode<B>(src: const u8[:], out: B&)
fn base64url_decode<B>(src: const u8[:], out: B&) -> bool

// core/crypto/sha.goose & core/crypto/md5.goose
struct Sha256Ctx { .. }                     struct Sha384Ctx { .. }
struct Sha512Ctx { .. }                     struct Sha512_256Ctx { .. }
struct Md5Context { .. }
fn sha256(data: const u8[:]) -> u8[32]      fn sha384(data: const u8[:]) -> u8[48]
fn sha512(data: const u8[:]) -> u8[64]      fn sha512_256(data: const u8[:]) -> u8[32]
fn sha1(data: const u8[:]) -> u8[20]        fn md5(data: const u8[:]) -> u8[16]
fn hmac_sha256(key: const u8[:], msg: const u8[:]) -> u8[32]
fn hmac_sha384(key: const u8[:], msg: const u8[:]) -> u8[48]
fn hmac_sha512(key: const u8[:], msg: const u8[:]) -> u8[64]
fn hkdf_extract(salt: const u8[:], ikm: const u8[:]) -> u8[32]
fn hkdf_extract_384(salt: const u8[:], ikm: const u8[:]) -> u8[48]
fn hkdf_expand_32(prk: const u8[32]&, info: const u8[:]) -> u8[32]
fn hkdf_sha256_32(salt: const u8[:], ikm: const u8[:], info: const u8[:]) -> u8[32]
fn hkdf_expand_bytes_256(prk: const u8[32]&, info: const u8[:], out: u8[:])
fn hkdf_expand_bytes_384(prk: const u8[48]&, info: const u8[:], out: u8[:])

// core/crypto/aes.goose & core/crypto/chacha.goose
struct Aes128KeySchedule { .. }             struct Aes256KeySchedule { .. }
fn aes128_gcm_seal<B>(key: const u8[16]&, nonce: const u8[12]&, aad: const u8[:], plaintext: const u8[:], out_ciphertext: B&, out_tag: u8[16]&)
fn aes128_gcm_open<B>(key: const u8[16]&, nonce: const u8[12]&, aad: const u8[:], ciphertext: const u8[:], tag: const u8[16]&, out_plaintext: B&) -> bool
fn aes128_gcm_seal_inplace(key: const u8[16]&, nonce: const u8[12]&, aad: const u8[:], buf: u8[:], out_tag: u8[16]&)
fn aes128_gcm_open_inplace(key: const u8[16]&, nonce: const u8[12]&, aad: const u8[:], buf: u8[:], tag: const u8[16]&) -> bool
fn aes256_gcm_seal<B>(key: const u8[32]&, nonce: const u8[12]&, aad: const u8[:], plaintext: const u8[:], out_ciphertext: B&, out_tag: u8[16]&)
fn aes256_gcm_open<B>(key: const u8[32]&, nonce: const u8[12]&, aad: const u8[:], ciphertext: const u8[:], tag: const u8[16]&, out_plaintext: B&) -> bool
fn aes256_gcm_seal_inplace(key: const u8[32]&, nonce: const u8[12]&, aad: const u8[:], buf: u8[:], out_tag: u8[16]&)
fn aes256_gcm_open_inplace(key: const u8[32]&, nonce: const u8[12]&, aad: const u8[:], buf: u8[:], tag: const u8[16]&) -> bool
fn aes_gcm_seal_pure(key: const u8[:], nonce: const u8[12]&, aad: const u8[:], plaintext: const u8[:], out_ct: u8[:], out_tag: u8[16]&)
fn aes_gcm_open_pure(key: const u8[:], nonce: const u8[12]&, aad: const u8[:], ciphertext: const u8[:], tag: const u8[16]&, out_pt: u8[:]) -> bool
fn hkdf_aes256_gcm_seal<B>(ikm: const u8[:], salt: const u8[:], info: const u8[:], nonce: const u8[12]&, aad: const u8[:], plaintext: const u8[:], out: B&)
fn hkdf_aes256_gcm_open<B>(ikm: const u8[:], salt: const u8[:], info: const u8[:], nonce: const u8[12]&, aad: const u8[:], ciphertext_and_tag: const u8[:], out: B&) -> bool
fn hchacha20(key: const u8[32]&, nonce: const u8[16]&) -> u8[32]
fn chacha20_block(key: const u8[32]&, counter: u32, nonce: const u8[12]&) -> u8[64]
fn chacha20_xor<B>(key: const u8[32]&, counter: u32, nonce12: const u8[12]&, input: const u8[:], out: B&) -> bool
fn poly1305_mac(key: const u8[32]&, msg: const u8[:]) -> u8[16]
fn chacha20_poly1305_seal_pure(key: const u8[32]&, nonce: const u8[12]&, aad: const u8[:], plaintext: const u8[:], out_ct: u8[:], out_tag: u8[16]&)
fn chacha20_poly1305_open_pure(key: const u8[32]&, nonce: const u8[12]&, aad: const u8[:], ciphertext: const u8[:], tag: const u8[16]&, out_pt: u8[:]) -> bool
fn chacha20_poly1305_seal<B>(key: const u8[32]&, nonce: const u8[12]&, aad: const u8[:], plaintext: const u8[:], out_ciphertext: B&, out_tag: u8[16]&)
fn chacha20_poly1305_open<B>(key: const u8[32]&, nonce: const u8[12]&, aad: const u8[:], ciphertext: const u8[:], tag: const u8[16]&, out_plaintext: B&) -> bool
fn chacha20_poly1305_seal_inplace(key: const u8[32]&, nonce: const u8[12]&, aad: const u8[:], buf: u8[:], out_tag: u8[16]&)
fn chacha20_poly1305_open_inplace(key: const u8[32]&, nonce: const u8[12]&, aad: const u8[:], buf: u8[:], tag: const u8[16]&) -> bool
fn xchacha20_poly1305_seal<B>(key: const u8[32]&, nonce24: const u8[24]&, plaintext: const u8[:], aad: const u8[:], out_ciphertext: B&) -> u8[16], bool
fn xchacha20_poly1305_open<B>(key: const u8[32]&, nonce: const u8[24]&, aad: const u8[:], ciphertext: const u8[:], tag: const u8[16]&, out_plaintext: B&) -> bool

// core/crypto/x25519.goose, core/crypto/ed25519.goose, core/crypto/ecdsa.goose & core/crypto/rsa.goose
struct Fe10 { .. }                          struct EdPoint { .. }
struct Ed25519KeyPair { .. }                struct U256 { .. }
struct P256Point { .. }                     struct U384 { .. }
struct P384Point { .. }
fn x25519_scalarmult(scalar: const u8[32]&, point: const u8[32]&) -> u8[32]
fn x25519_base_scalarmult(scalar: const u8[32]&) -> u8[32]
fn x25519_shared_secret(private_key: const u8[32]&, peer_public: const u8[32]&) -> u8[32], bool
fn ed25519_public_key(seed: const u8[32]&) -> u8[32]
fn ed25519_keypair(seed: const u8[32]&) -> Ed25519KeyPair
fn ed25519_sign(seed: const u8[32]&, msg: const u8[:]) -> u8[64]
fn ed25519_verify(pub_key: const u8[32]&, msg: const u8[:], sig: const u8[64]&) -> bool
fn decode_p256_public_key(sec1: const u8[:]) -> P256Point, bool
fn ecdsa_p256_decode_der_sig(der: const u8[:]) -> u8[64], bool
fn ecdsa_p256_encode_der_sig<B>(raw_sig: const u8[64]&, out: B&)
fn ecdsa_p256_public_key(priv_key: const u8[32]&) -> u8[65], bool
fn ecdsa_p256_sign(priv_key: const u8[32]&, msg: const u8[:]) -> u8[64], bool
fn ecdsa_p256_verify(pub_key_sec1: const u8[:], msg: const u8[:], sig_raw_or_der: const u8[:]) -> bool
fn decode_p384_public_key(sec1: const u8[:]) -> P384Point, bool
fn ecdsa_p384_decode_der_sig(der: const u8[:]) -> u8[96], bool
fn ecdsa_p384_public_key(priv_key: const u8[48]&) -> u8[97], bool
fn ecdsa_p384_sign(priv_key: const u8[48]&, msg: const u8[:]) -> u8[96], bool
fn ecdsa_p384_verify(pub_key_sec1: const u8[:], msg: const u8[:], sig_raw_or_der: const u8[:]) -> bool
fn rsa_mod_exp(base_be: const u8[:], exp_be: const u8[:], mod_be: const u8[:], out: u8[:]) -> bool
fn parse_rsa_public_key_der(spki_or_pkcs1: const u8[:]) -> const u8[:], const u8[:], bool
fn rsa_pkcs1_sha256_verify(n_be: const u8[:], e_be: const u8[:], msg: const u8[:], sig: const u8[:]) -> bool
fn rsa_pkcs1_sha384_verify(n_be: const u8[:], e_be: const u8[:], msg: const u8[:], sig: const u8[:]) -> bool
fn rsa_pkcs1_sha256_verify_der(spki_der: const u8[:], msg: const u8[:], sig: const u8[:]) -> bool
fn rsa_pkcs1_sha256_sign(n_be: const u8[:], d_be: const u8[:], msg: const u8[:], out_sig: u8[:]) -> bool
fn rsa_pss_sha256_verify(n_be: const u8[:], e_be: const u8[:], msg: const u8[:], sig: const u8[:]) -> bool
fn rsa_pss_sha384_verify(n_be: const u8[:], e_be: const u8[:], msg: const u8[:], sig: const u8[:]) -> bool
fn rsa_pss_sha512_verify(n_be: const u8[:], e_be: const u8[:], msg: const u8[:], sig: const u8[:]) -> bool
fn rsa_pss_sha256_verify_der(spki_der: const u8[:], msg: const u8[:], sig: const u8[:]) -> bool
fn rsa_pss_sha384_verify_der(spki_der: const u8[:], msg: const u8[:], sig: const u8[:]) -> bool
fn rsa_pss_sha256_sign(n_be: const u8[:], d_be: const u8[:], msg: const u8[:], salt: const u8[:], out_sig: u8[:]) -> bool
fn rsa_pss_sha512_sign(n_be: const u8[:], d_be: const u8[:], msg: const u8[:], salt: const u8[:], out_sig: u8[:]) -> bool
```

Provides constant-time comparisons and DSE-proof zeroization
(`core/crypto/ct.goose`), OS-backed CSPRNG via stdlib `::random_bytes` with DST
override (`core/crypto/csprng.goose`), RFC 4648 Base64 and Base64url codecs
(`core/crypto/base64.goose`), and zero-allocation facades over
`SorinS/goose-crypto` (`bignum`) for SHA-2/SHA-1/MD5 digests, HMAC, and HKDF
(`core/crypto/sha.goose`, `core/crypto/md5.goose`), AES-GCM
(`core/crypto/aes.goose`), RFC 8439 ChaCha20-Poly1305 and XChaCha20-Poly1305
(`core/crypto/chacha.goose`), RFC 7748 X25519 (`core/crypto/x25519.goose`), RFC
8032 Ed25519 (`core/crypto/ed25519.goose`), FIPS 186-5 ECDSA P-256/P-384
(`core/crypto/ecdsa.goose`), and RFC 8017 RSA-PKCS1v1.5 and RSA-PSS
(`core/crypto/rsa.goose`). Hardware acceleration (AES-NI, PCLMULQDQ, AVX2,
SHA-NI, ARM64 AES/PMULL/SHA2) is supplied by `goose-crypto`. All AEAD `*_open`
routines verify the 16-byte tag in constant time before releasing plaintext, and
`x25519_shared_secret` rejects low-order all-zero shared secrets by returning
`false`.

### `core/compress/`: Lossless Compression & Checksums

```goose
// core/compress/checksum.goose & core/compress/deflate.goose
enum CompressError { .. }
struct DeflateConfig { .. }
fn crc32(buf: const u8[:]) -> u32           fn crc32_update(crc: u32, buf: const u8[:]) -> u32
fn adler32(buf: const u8[:]) -> u32         fn adler32_update(adler: u32, buf: const u8[:]) -> u32
fn xxh64(buf: const u8[:], seed: u64 = 0) -> u64
fn xxh64_digest_32(buf: const u8[:]) -> u32
fn deflate<B>(src: const u8[:], out: B&) -> bool
fn deflate_with_dict<B>(src: const u8[:], dict: const u8[:], out: B&) -> bool
fn deflate_block<B>(src: const u8[:], is_final: bool, out: B&) -> bool
fn inflate<B>(src: const u8[:], out: B&) -> bool
fn inflate_ex<B>(src: const u8[:], out: B&) -> CompressError
fn inflate_with_dict<B>(src: const u8[:], dict: const u8[:], out: B&) -> bool
fn inflate_with_limit<B>(src: const u8[:], out: B&, max_output_len: i64) -> CompressError
fn inflate_with_dict_limit<B>(src: const u8[:], dict: const u8[:], out: B&, max_output_len: i64) -> CompressError

// core/compress/gzip.goose, core/compress/zlib.goose & core/compress/zstd.goose
fn gzip_compress<B>(src: const u8[:], out: B&) -> bool
fn gzip_compress_with_header<B>(src: const u8[:], filename: const u8[:], comment: const u8[:], mtime: u32, out: B&) -> bool
fn gzip_decompress<B>(src: const u8[:], out: B&) -> bool
fn gzip_decompress_with_limit<B>(src: const u8[:], out: B&, max_output_len: i64) -> CompressError
fn parse_gzip_header_offset(src: const u8[:]) -> i64, bool
fn zlib_compress<B>(src: const u8[:], out: B&) -> bool
fn zlib_compress_with_dict<B>(src: const u8[:], dict: const u8[:], out: B&) -> bool
fn zlib_decompress<B>(src: const u8[:], out: B&) -> bool
fn zlib_decompress_with_dict<B>(src: const u8[:], dict: const u8[:], out: B&) -> bool
fn zlib_decompress_with_limit<B>(src: const u8[:], out: B&, max_output_len: i64) -> CompressError
fn zlib_decompress_with_dict_limit<B>(src: const u8[:], dict: const u8[:], out: B&, max_output_len: i64) -> CompressError
fn zstd_compress<B>(src: const u8[:], out: B&) -> bool
fn zstd_compress_level<B>(src: const u8[:], level: i32, out: B&) -> bool
fn zstd_compress_with_dict<B>(src: const u8[:], dict: const u8[:], out: B&) -> bool
fn zstd_decompress<B>(src: const u8[:], out: B&) -> bool
fn zstd_decompress_with_limit<B>(src: const u8[:], out: B&, max_output_len: i64) -> CompressError
fn zstd_decompress_with_dict<B>(src: const u8[:], dict: const u8[:], out: B&) -> bool
fn zstd_decompress_with_dict_limit<B>(src: const u8[:], dict: const u8[:], out: B&, max_output_bytes: i64) -> bool, CompressError
fn zstd_decompress_frames_incremental<B>(src: const u8[:], out: B&) -> i64, bool

// core/compress/brotli_dict.goose, core/compress/brotli.goose & core/compress/stream.goose
const BROTLI_DICTIONARY: const u8[:]
enum FlushMode { .. }                       enum ContainerFormat { .. }
struct ZStreamCompressor { .. }             struct ZStreamDecompressor { .. }
fn brotli_transform_word<B>(word: const u8[:], transform_idx: u32, out: B&) -> bool
fn brotli_lookup_dictionary_word<B>(distance: u32, max_dist: u32, copy_len: u32, out: B&) -> bool
fn brotli_compress<B>(src: const u8[:], out: B&) -> bool
fn brotli_decompress<B>(src: const u8[:], out: B&) -> bool
fn brotli_decompress_with_limit<B>(src: const u8[:], out: B&, max_output_len: i64) -> CompressError
fn brotli_decompress_with_dict<B>(src: const u8[:], dict: const u8[:], out: B&) -> bool
fn brotli_decompress_with_dict_limit<B>(src: const u8[:], dict: const u8[:], out: B&, max_output_bytes: i64) -> bool, CompressError
fn detect_container_format(src: const u8[:]) -> ContainerFormat
fn new_zstream_compressor(fmt: ContainerFormat = ContainerFormat.Deflate) -> ZStreamCompressor
fn zstream_write<B>(zs: ZStreamCompressor&, chunk: const u8[:], out: B&, mode: FlushMode = FlushMode.NoFlush) -> bool
fn zstream_finish<B>(zs: ZStreamCompressor&, out: B&) -> bool
fn new_zstream_decompressor(fmt: ContainerFormat = ContainerFormat.Deflate) -> ZStreamDecompressor
fn zstream_decompress_write<B>(zd: ZStreamDecompressor&, chunk: const u8[:], out: B&) -> bool
fn zstream_decompress_write_limit<B>(zd: ZStreamDecompressor&, chunk: const u8[:], out: B&, max_output_len: i64) -> CompressError
```

Implements CRC-32, Adler-32, and XXH64 checksums
(`core/compress/checksum.goose`), RFC 1951 DEFLATE
(`core/compress/deflate.goose`), RFC 1952 GZIP (`core/compress/gzip.goose`), RFC
1950 ZLIB (`core/compress/zlib.goose`), RFC 8878 Zstandard
(`core/compress/zstd.goose`), RFC 7932 Brotli and its 120 KiB static dictionary
(`core/compress/brotli.goose`, `core/compress/brotli_dict.goose`), and streaming
auto-detecting codecs (`core/compress/stream.goose`). All `*_with_limit`
functions abort decompression immediately with
`CompressError.OutputLimitExceeded` if uncompressed output exceeds
`max_output_len`.

### `core/math/`: Non-Cryptographic Hashing & Flat SWAR Index

```goose
// core/math/hash.goose
fn fnv1a_32(data: const u8[:]) -> u32       fn fnv1a_64(data: const u8[:]) -> u64
fn wyhash64(data: const u8[:], seed: u64 = 0) -> u64
fn wyhash64_with_secret(data: const u8[:], seed: u64, secret: const u64[4]&) -> u64
fn hash_combine_u64(seed: u64, val: u64) -> u64
```

Includes FNV-1a and WyHash64 non-cryptographic hashes (`core/math/hash.goose`)
and the SWAR flat hash index (`core/math/flat_index.goose`). Checked/saturating
arithmetic, endian codecs, bit helpers, and `WyRand` live in
`Lemon4ksan/goose-core@v0.1.3`.

### `core/time/`: Clocks, Durations & RFC Date Formatting

```goose
// core/time/duration.goose & core/time/clock.goose
struct Duration { ns: i64 }
struct MonotonicInstant { ns: i64 }
struct Stopwatch { .. }
struct Deadline { .. }
fn nanos(n: i64) -> Duration                fn micros(u: i64) -> Duration
fn millis(m: i64) -> Duration               fn secs(s: i64) -> Duration
fn mins(m: i64) -> Duration                 fn hours(h: i64) -> Duration
fn days(d: i64) -> Duration
fn as_nanos(d: Duration) -> i64             fn as_micros(d: Duration) -> i64
fn as_millis(d: Duration) -> i64            fn as_secs(d: Duration) -> i64
fn monotonic_now() -> MonotonicInstant
fn duration_since(later: MonotonicInstant, earlier: MonotonicInstant) -> Duration
fn stopwatch() -> Stopwatch
fn elapsed(sw: const Stopwatch&) -> Duration
fn restart(sw: Stopwatch&) -> Duration
fn deadline_after(dur: Duration) -> Deadline
fn is_expired(dl: const Deadline&) -> bool
fn remaining(dl: const Deadline&) -> Duration
fn sleep(dur: Duration)

// core/time/calendar.goose, core/time/time.goose & core/time/format.goose
enum Month { .. }                           enum Weekday { .. }
struct Time { .. }
fn days_to_civil(z: i64) -> i32, u8, u8     fn civil_to_days(y: i32, m: u8, d: u8) -> i64
fn is_leap_year(y: i32) -> bool             fn days_in_month(y: i32, m: u8) -> u8
fn now() -> Time                            fn utc(t: Time) -> Time
fn unix(t: Time) -> i64                     fn unix_milli(t: Time) -> i64
fn unix_micro(t: Time) -> i64               fn unix_nano(t: Time) -> i64
fn date(year: i32, month: u8, day: u8, hour: u8 = 0, min: u8 = 0, sec: u8 = 0, nsec: i32 = 0) -> Time
fn civil_parts(t: Time) -> i32, u8, u8, u8, u8, u8
fn add(t: Time, d: Duration) -> Time        fn sub(t: Time, d: Duration) -> Time
fn since(later: Time, earlier: Time) -> Duration
fn before(a: Time, b: Time) -> bool         fn after(a: Time, b: Time) -> bool
fn format_rfc3339<B>(t: Time, out: B&)
fn parse_rfc3339(raw_str: const u8[:]) -> Time, bool
fn format_http<B>(t: Time, out: B&)
fn parse_http_date(raw_str: const u8[:]) -> Time, bool
```

Provides nanosecond durations (`core/time/duration.goose`), monotonic clocks,
stopwatches, and deadlines (`core/time/clock.goose`), Howard Hinnant civil
calendar algorithms (`core/time/calendar.goose`), UTC wall-clock timestamps
(`core/time/time.goose`), and RFC 3339 and RFC 9110 §5.6.7 HTTP date
(`IMF-fixdate`, `rfc850-date`, `asctime-date`) parsers and formatters
(`core/time/format.goose`).

## Public API

Standalone single-file machines in `core/` carry zero mutable globals and zero
`goose-crypto` dependencies. Their fixed-size structs use no `[>..]` arrays
(`NestArena<T>` is an optional caller-owned `root struct` container). Import
them individually (for example `import core.time.gcra;`) to avoid pulling in
`core.goose` globals.

```goose
// core/time/gcra.goose
struct GcraRule { .. }
struct GcraDecision { .. }
fn new_gcra_rule(rate_per_sec: u64, burst_capacity: u64) -> GcraRule
fn gcra_clamp_drift(tat_old: u64, now_ns: u64, limit_window: u64, floor_tat: u64 = 0) -> u64
fn gcra_remaining_burst(rule: const GcraRule&, tat_new: u64, now_ns: u64) -> u64
fn gcra_eval(rule: const GcraRule&, tat_ns: u64, cost: u64, now_ns: u64, floor_tat: u64 = 0) -> GcraDecision, u64
fn gcra_allow(rule: const GcraRule&, tat_ns: u64&, now_ns: u64, cost: u64 = 1) -> bool
fn gcra_peek(rule: const GcraRule&, tat_ns: u64, cost: u64, now_ns: u64, floor_tat: u64 = 0) -> GcraDecision
fn gcra_penalize(rule: const GcraRule&, tat_ns: u64&, penalty_ns: u64, now_ns: u64, floor_tat: u64&)

// core/gcra.goose
struct GcraConfig { .. }
struct GcraCell { .. }
fn new_gcra_config(rate_per_sec: u64, burst_capacity: u64) -> GcraConfig
fn gcra_check(config: const GcraConfig&, cell: GcraCell&, cost: u64, now_ns: u64) -> GcraDecision
fn gcra_reset(cell: GcraCell&)

// core/time/airbrake.goose
struct AirbrakePolicy { .. }
struct Airbrake { .. }
fn airbrake_reset(ab: Airbrake&)
fn airbrake_arm_header(ab: Airbrake&, now_ns: u64, timeout_ns: u64) -> u64
fn airbrake_disarm_header(ab: Airbrake&)
fn airbrake_header_expired(ab: const Airbrake&, now_ns: u64) -> bool
fn airbrake_note_cont(ab: Airbrake&, max_cont: u16) -> bool
fn airbrake_note_empty(ab: Airbrake&, is_empty: bool, max_streak: u8) -> bool
fn airbrake_check_rst(ab: Airbrake&, pol: const AirbrakePolicy&, now_ns: u64) -> bool
fn airbrake_check_ping(ab: Airbrake&, pol: const AirbrakePolicy&, now_ns: u64) -> bool
fn airbrake_check_settings(ab: Airbrake&, pol: const AirbrakePolicy&, now_ns: u64) -> bool
fn airbrake_check_tiny_data(ab: Airbrake&, pol: const AirbrakePolicy&, payload_len: u32, end_stream: bool, now_ns: u64) -> bool
fn airbrake_check_prio_update(ab: Airbrake&, pol: const AirbrakePolicy&, now_ns: u64) -> bool

// core/io/molt.goose
enum MoltPhase { Free, Live, Draining, Ready }
struct MoltSlot { .. }
fn molt_next_gen(cur: u64) -> u64
fn molt_next_gen_u16(cur: u16) -> u16
fn molt_has_op(mask: u8, bit: u8) -> bool
fn molt_set_op(mask: u8&, bit: u8)
fn molt_clear_op(mask: u8&, cancel: u8&, bit: u8)
fn molt_mask_pending(ops_mask: u8, drain_mask: u8) -> bool
fn molt_begin_drain_mask(phase: MoltPhase&, ops_mask: u8, drain_mask: u8) -> bool
fn molt_can_reclaim_mask(phase: MoltPhase, ops_mask: u8, drain_mask: u8) -> bool
fn molt_arm(m: MoltSlot&) -> u64, bool
fn molt_begin_op(m: MoltSlot&) -> bool
fn molt_begin_op_bit(m: MoltSlot&, bit: u8) -> bool
fn molt_cancel_op_bit(m: MoltSlot&, bit: u8) -> bool
fn molt_begin_drain(m: MoltSlot&) -> bool
fn molt_finish_op(m: MoltSlot&) -> bool
fn molt_finish_op_bit(m: MoltSlot&, bit: u8) -> bool
fn molt_can_reclaim(m: const MoltSlot&) -> bool
fn molt_reclaim(m: MoltSlot&) -> bool

// core/io/nest.goose
struct NestHandle { .. }
struct NestSlot<T> { .. }
struct NestFreeState { .. }
struct NestFifo { .. }
root struct NestArena<T> { .. }
fn nest_acquire<T>(slots: NestSlot<T>[:], fs: NestFreeState&, init_val: T) -> NestHandle, bool
fn nest_acquire_with<T, F>(slots: NestSlot<T>[:], fs: NestFreeState&) -> NestHandle, bool
fn nest_arena_acquire<T>(items: NestSlot<T>[>..]&, fs: NestFreeState&, max_live: i32, init_val: T) -> NestHandle, bool
fn nest_arena_acquire_with<T, F>(items: NestSlot<T>[>..]&, fs: NestFreeState&, max_live: i32) -> NestHandle, bool
fn nest_lookup<T>(slots: const NestSlot<T>[:], h: NestHandle) -> i64
fn nest_begin_op<T>(slots: NestSlot<T>[:], h: NestHandle) -> bool
fn nest_begin_op_bit<T>(slots: NestSlot<T>[:], h: NestHandle, bit: u8) -> bool
fn nest_begin_drain<T>(slots: NestSlot<T>[:], h: NestHandle) -> bool
fn nest_finish_op<T>(slots: NestSlot<T>[:], h: NestHandle) -> bool
fn nest_finish_op_bit<T>(slots: NestSlot<T>[:], h: NestHandle, bit: u8) -> bool
fn nest_reclaim_with<T, F>(slots: NestSlot<T>[:], fs: NestFreeState&, h: NestHandle) -> bool
fn nest_reclaim<T>(slots: NestSlot<T>[:], fs: NestFreeState&, h: NestHandle) -> bool
fn nest_release_with<T, F>(slots: NestSlot<T>[:], fs: NestFreeState&, h: NestHandle) -> bool
fn nest_release<T>(slots: NestSlot<T>[:], fs: NestFreeState&, h: NestHandle) -> bool
fn nest_arena_trim<T>(items: NestSlot<T>[>..]&, fs: NestFreeState&, min_keep: i64 = 0) -> i64
fn nest_fifo_push<T>(slots: NestSlot<T>[:], fifo: NestFifo&, h: NestHandle) -> bool
fn nest_fifo_pop<T>(slots: NestSlot<T>[:], fifo: NestFifo&) -> NestHandle, bool
fn nest_fifo_unlink_if<T, F>(slots: NestSlot<T>[:], fifo: NestFifo&) -> NestHandle, bool
fn nest_fifo_unlink<T>(slots: NestSlot<T>[:], fifo: NestFifo&, h: NestHandle) -> bool
```
