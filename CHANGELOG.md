# Changelog

## [0.10.0](https://github.com/Lemon4ksan/goose-wing/compare/v0.9.0...v0.10.0) (2027-01-02)


### Features

* **async:** port stackless coroutine runtime onto current main ([51662d6](https://github.com/Lemon4ksan/goose-wing/commit/51662d609f1abe0bd76da282b738d996a98ff379))
* **quic,http2,http3,dns:** add slice-output and binary-address APIs ([#108](https://github.com/Lemon4ksan/goose-wing/issues/108)) ([85e2a5e](https://github.com/Lemon4ksan/goose-wing/commit/85e2a5e884745a827caf8ffeff29427506077dd5))
* **quic,tls:** add system crypto and QUIC-TLS backend for wing_quic ([#104](https://github.com/Lemon4ksan/goose-wing/issues/104)) ([b1740bc](https://github.com/Lemon4ksan/goose-wing/commit/b1740bc0a4d13382c7f2e2eb11d824bf38cc4926))


### Bug Fixes

* address open code-scanning findings ([#109](https://github.com/Lemon4ksan/goose-wing/issues/109)) ([5e0bf44](https://github.com/Lemon4ksan/goose-wing/commit/5e0bf44c0f14341fd34636d4e705894acfc9f3f4))
* address pre-release audit findings ([#111](https://github.com/Lemon4ksan/goose-wing/issues/111)) ([9cd0412](https://github.com/Lemon4ksan/goose-wing/commit/9cd041203706efa7c795ec8aa90e035152cf7ffb))
* **async:** drop redundant task id cast for timer tag ([8c97c0e](https://github.com/Lemon4ksan/goose-wing/commit/8c97c0e6cd9486dfe33746bd043fc4ad484bd03a))
* **async:** follow goose-core and wing API moves on main ([6aa55f8](https://github.com/Lemon4ksan/goose-wing/commit/6aa55f8dbabfe7c120a76b5c8e61517eb17a5f8b))
* **async:** use goose-core scan and saturating helpers ([232181b](https://github.com/Lemon4ksan/goose-wing/commit/232181b96d58a8113c15a2c10b11c5ba3ca15a43))
* **checkfree:** establish equal slice lengths before copy_from ([1b9d0e7](https://github.com/Lemon4ksan/goose-wing/commit/1b9d0e7d5db4cdd8a3e31390da8f22b6560f3a40))
* **grpc:** roll back partial headers when request build fails ([#105](https://github.com/Lemon4ksan/goose-wing/issues/105)) ([5f7d9b6](https://github.com/Lemon4ksan/goose-wing/commit/5f7d9b6831f5f2306de0e61242f51ff7afbde5f9))
* **grpc:** validate call configs and keep request builders transactional ([#102](https://github.com/Lemon4ksan/goose-wing/issues/102)) ([f12af61](https://github.com/Lemon4ksan/goose-wing/commit/f12af6173aebbabe88c23e090dcb3749f938996c))
* restore green CI and resolve QUIC-TLS review findings ([#106](https://github.com/Lemon4ksan/goose-wing/issues/106)) ([cee1a68](https://github.com/Lemon4ksan/goose-wing/commit/cee1a68ee8e84798ea0b63e5c667966cd5e7b589))
* **spar:** drop unreachable resize guard in hpack_decode_string ([f213441](https://github.com/Lemon4ksan/goose-wing/commit/f213441d29d85a8e19b63719fe77bc6a0352a1cc))


### Performance Improvements

* convert checkfree functions to abortfree ([8d48e2f](https://github.com/Lemon4ksan/goose-wing/commit/8d48e2f0f2368d1f9a01721c5f169ee920c89c86))
* **http:** add bounds contracts to internal scanners ([08d5c95](https://github.com/Lemon4ksan/goose-wing/commit/08d5c9510d83f5c459c8a00c7deb0422421e728c))
* **server:** use optional index type for spill slab handles ([e0f9847](https://github.com/Lemon4ksan/goose-wing/commit/e0f984755ad4a12a912882b76000e4f9383a00d1))

## [0.9.0](https://github.com/Lemon4ksan/goose-wing/compare/v0.8.0...v0.9.0) (2026-12-30)


### Features

* **cli:** unbounded multi-transfer CliPlan, curl parity, and wing engine flags ([#78](https://github.com/Lemon4ksan/goose-wing/issues/78)) ([212891f](https://github.com/Lemon4ksan/goose-wing/commit/212891f9794133b582752e710065d494680ad7c1))
* **proxy,tls:** drop underscore request headers by default and add pure TLS SNI rejection ([71b6310](https://github.com/Lemon4ksan/goose-wing/commit/71b6310fa13c2ee79c6b89bd7ef14034f1705664))


### Bug Fixes

* **bce:** prove tail and shifted-unmask bounds for zero-bce gate ([72bad46](https://github.com/Lemon4ksan/goose-wing/commit/72bad4639385121eeefe52ff7890fc6bed30578c))
* **cli,grpc,http,server:** resolve security alerts and review findings ([4b4d2c2](https://github.com/Lemon4ksan/goose-wing/commit/4b4d2c2f6a3d1a837ccc8f128aedd691727509a9))
* **client:** isolate H2 realtime SETTINGS by HPACK slot, keep sibling WINDOW_UPDATE, and close partial writes ([49561bf](https://github.com/Lemon4ksan/goose-wing/commit/49561bf90251f71f63ff0657f7645c17accab540))
* **client:** prove 0-BCE in H2 realtime loop, retire conn on RST fail, and cap mux windows ([a112978](https://github.com/Lemon4ksan/goose-wing/commit/a112978325f407518ea347e54009be328ada54aa))
* **cookie,net,http3:** fix deceptive defaults, REP fallback, and ALPN probe ([#79](https://github.com/Lemon4ksan/goose-wing/issues/79)) ([5359f87](https://github.com/Lemon4ksan/goose-wing/commit/5359f87c32581b7db809dda14c4d1fd80da7c406))
* **core,client,tests:** address PR [#96](https://github.com/Lemon4ksan/goose-wing/issues/96) CI and CodeRabbit review findings ([1afe7ce](https://github.com/Lemon4ksan/goose-wing/commit/1afe7ce8c18db964d9fb963eb168a160a708ddd2))
* **core,client:** resolve Antigravity security alerts [#1425](https://github.com/Lemon4ksan/goose-wing/issues/1425)-[#1451](https://github.com/Lemon4ksan/goose-wing/issues/1451) ([3a8b3f9](https://github.com/Lemon4ksan/goose-wing/commit/3a8b3f953e5edf48c977af25c03beb3a093dc152))
* **lean:** pass required trailers field in ClientStreamProps guards ([6ee5af5](https://github.com/Lemon4ksan/goose-wing/commit/6ee5af5d4d6861bc654dff3b0902d4bfafc4e9bb))
* resolve goosew cyclic default and borrow-shrink checks ([f6c5a2d](https://github.com/Lemon4ksan/goose-wing/commit/f6c5a2dab6f36e54145e7eab656d9b061dfe48fb))
* **security:** resolve Python CodeQL and Dockerfile Scorecard pinning alerts ([a789231](https://github.com/Lemon4ksan/goose-wing/commit/a7892318cddc435618c82e6d0e0b960ef431efd9))
* **shim:** remove lstat+unlink TOCTOU in wing_unix_seq_listen (CodeQL [#1027](https://github.com/Lemon4ksan/goose-wing/issues/1027)) ([47d5d3d](https://github.com/Lemon4ksan/goose-wing/commit/47d5d3de8d12c10f89912f548d04adc3a11e795a))
* **tls:** reject QUIC transport_parameters (0x0039) in deferred-SNI fast scanner ([0abacaa](https://github.com/Lemon4ksan/goose-wing/commit/0abacaa6a7a0c68465b4ec6ad5e5e10ba5a3a12c))
* **wing_base,docs:** add h1_loop shims to wing_base.build and clarify wing_h1_crypto namespaces ([dfe1a34](https://github.com/Lemon4ksan/goose-wing/commit/dfe1a340efbf438442f65f58432276d7eba658aa))


### Performance Improvements

* optimize async io_uring reactor, TLS listener, H1 fast path, and Brotli ([#97](https://github.com/Lemon4ksan/goose-wing/issues/97)) ([c7d0c4c](https://github.com/Lemon4ksan/goose-wing/commit/c7d0c4cbedaf99d4cf781459a0a0422a50fd7b38))
* **simd:** add checkfree simd fn kernels for ws, base64, blake3, hdr_val, and ct_eq ([b5c6425](https://github.com/Lemon4ksan/goose-wing/commit/b5c642532b8b10573d8ac77daf1e004a4466ee25))
* **tls:** coalesce server encrypted flight, skip deferred-SNI double parse, and batch CSPRNG ([49b1f2e](https://github.com/Lemon4ksan/goose-wing/commit/49b1f2ea03c575d031f908df1ffe59c81801e130))

## [0.8.0](https://github.com/Lemon4ksan/goose-wing/compare/v0.7.0...v0.8.0) (2026-12-27)


### Features

* **net,core:** isolate accel ext gen, batch uring poller, add intrusive timer wheel, and expand uring datapath ([cea4d77](https://github.com/Lemon4ksan/goose-wing/commit/cea4d773231790fc1586af3c428fcd8590795fe2))
* **net:** v0.8.0 OS networking primitives, fdtable reserve, dual-stack UDP, splice burst, and SCM_RIGHTS ([a215419](https://github.com/Lemon4ksan/goose-wing/commit/a215419421cda970d656f63445c0b25d3dc8960f))
* **packaging,docs:** add wing_base dotted composition, zero-crypto wing_dns, wire/core relocations, and v0.8 migration tooling ([3e3d0b8](https://github.com/Lemon4ksan/goose-wing/commit/3e3d0b88964b1245e562192b57ebb3c37adced47))
* **proto,dns:** implement v0.8.0 items 3, 4, 15, 17, 22, 23 ([be452d4](https://github.com/Lemon4ksan/goose-wing/commit/be452d4a164443a08b784413f25493b3fbeaf13a))
* **tls,crypto:** atomic client cert rotation, OpenSSL PQ client, in-place ChaCha20, compact TlsStream ([0cd5fcc](https://github.com/Lemon4ksan/goose-wing/commit/0cd5fccc0e0aee0b1b61d13fb2084cf47a11b12d))


### Bug Fixes

* **net:** use COOP_TASKRUN+TASKRUN_FLAG for UringPoller, keep ensure_rx_scratch live, and update security_net_test ([6ca989c](https://github.com/Lemon4ksan/goose-wing/commit/6ca989c5259300641520e2521fdf6fa9cec7dfff))
* **packaging:** restore wing_http2 clock/chacha imports, guard h1 method cap, and harden migration codemod ([9bb8a0c](https://github.com/Lemon4ksan/goose-wing/commit/9bb8a0cb56cadc090b4b03f8b8c8b9f541013060))
* **tls:** unify peer close_notify state parity across OpenSSL, SecureTransport, and PureGoose ([1c60dee](https://github.com/Lemon4ksan/goose-wing/commit/1c60dee0545b39ae8f7df5222cfd3b05630fbb97))

## [0.7.0](https://github.com/Lemon4ksan/goose-wing/compare/v0.6.0...v0.7.0) (2026-12-26)


### Features

* **lean:** add 32 Wave 2 pure-kernel protocol proof modules (310 theorems) ([74f7e3b](https://github.com/Lemon4ksan/goose-wing/commit/74f7e3b626d06d4187e78c3c14e4058fee1cfbe7))
* **lean:** add 37 pure-kernel protocol proof modules (343 theorems) ([fa7ecfc](https://github.com/Lemon4ksan/goose-wing/commit/fa7ecfc1368af979114381f2a6d6aad86aebc357))
* **lean:** add 40 pure-kernel WingProofs modules for core, crypto, TLS, auth, security, net, and server ([af440bd](https://github.com/Lemon4ksan/goose-wing/commit/af440bdbf78757757585c73d512744486a27ddf4))
* **lean:** add 40 Wave 2 pure-kernel WingProofs modules for net, client, server, TLS, auth, security, and core ([a23058e](https://github.com/Lemon4ksan/goose-wing/commit/a23058e6c665ae562997410968ba95f279cc26a5))
* **lean:** integrate hiss v0.5.0 and add 26 WingProofs modules ([#61](https://github.com/Lemon4ksan/goose-wing/issues/61)) ([560f5c8](https://github.com/Lemon4ksan/goose-wing/commit/560f5c85f4ce302790d7104a177d96741e074fc4))
* **tls:** wire OpenSSL allowed_groups for shared contexts and standalone endpoints ([edf484b](https://github.com/Lemon4ksan/goose-wing/commit/edf484bfb66633e1e8fe27e54de30b603cd8148f))


### Bug Fixes

* **ci,lint,lean:** clear dead-code hits, sat_loop smells, and verify_wing_gate entry resolution ([110462e](https://github.com/Lemon4ksan/goose-wing/commit/110462eee5b00aab5ffa18fe9dfdde40236d1c28))
* **core:** keep ufcs each_window checkfree under -O0 ([b0cb601](https://github.com/Lemon4ksan/goose-wing/commit/b0cb6011e2cd0ae3076622a71a7c49da7c48bec5))
* **h1,spar:** prove remaining BCE bounds across all 145 targets ([89e085d](https://github.com/Lemon4ksan/goose-wing/commit/89e085d51a52decc7b512cbffe0114c59ca15952))
* **h1,url:** preserve buffered RX across peer EOF ([#36](https://github.com/Lemon4ksan/goose-wing/issues/36)), standalone ip.goose bounds, and README exports ([4893d9a](https://github.com/Lemon4ksan/goose-wing/commit/4893d9a1c7e5590f75901fbee7daaee62ecbc721))
* **hpack,qpack:** eliminate SWAR cross-lane borrow bypass in field-name validators ([92ac325](https://github.com/Lemon4ksan/goose-wing/commit/92ac3256eda9f038e7ef24cf95c4c46932dba158))
* **http2:** add TokenBucket PING/SETTINGS flood limiter and O(1) closed-stream TX cleanup ([c2ee298](https://github.com/Lemon4ksan/goose-wing/commit/c2ee2980a06b25738b4b602a7cb358376a986903))
* **http3,test:** transactional open_webtransport_bidi_stream rollback and regression coverage ([f82c356](https://github.com/Lemon4ksan/goose-wing/commit/f82c3569bf5649e31d8b816618f0c3a2c23a237c))
* **http:** remove AST-level inline on giant header dispatch switches to prevent -O2 compiler OOM ([69a4f1f](https://github.com/Lemon4ksan/goose-wing/commit/69a4f1fe0282650af48324d1c0bb8a8ada7f54c3))
* **http:** use truncating cast for bounded SFV decimal rounding in debug builds ([d7ff677](https://github.com/Lemon4ksan/goose-wing/commit/d7ff6779e22ce53420b9652475bc39bb0d09d5c0))
* **lean:** update 0.7.0 proofs, upgrade bug witnesses, clear all warnings ([d90f12a](https://github.com/Lemon4ksan/goose-wing/commit/d90f12a692c78600401c748693ebb183bf408dcd))
* **net,http2,client,quic,dns,grpc,ws,bogo:** fix Batch 2-5 protocol, framing, and leak bugs ([0dbe273](https://github.com/Lemon4ksan/goose-wing/commit/0dbe2731f14f190feb5009f0c9325041a1cc0621))
* **net,tls:** fix signed-crossing uniform_random and &gt;=2049-bit RSA min-bits check ([4fb7364](https://github.com/Lemon4ksan/goose-wing/commit/4fb736463e77aae9757a31ef4468440a924f4808))
* **proxy:** fix i32 saturation, metadata strip, H2 leak/Max-Forwards, TE, and stream framing ([cbe93c9](https://github.com/Lemon4ksan/goose-wing/commit/cbe93c902069d18cfc37a0838299486f0c1b2d4f))
* **proxy:** satisfy per-file lint depth/line limits, stripped-TE full framing, and Via OWS trim ([4e3f467](https://github.com/Lemon4ksan/goose-wing/commit/4e3f467ae9eeb1d3764a1c6267d7d7455c02df82))
* **security:** close residual code-scan defects ([#800](https://github.com/Lemon4ksan/goose-wing/issues/800), [#771](https://github.com/Lemon4ksan/goose-wing/issues/771), [#775](https://github.com/Lemon4ksan/goose-wing/issues/775), [#776](https://github.com/Lemon4ksan/goose-wing/issues/776), [#780](https://github.com/Lemon4ksan/goose-wing/issues/780), [#793](https://github.com/Lemon4ksan/goose-wing/issues/793), [#798](https://github.com/Lemon4ksan/goose-wing/issues/798), [#824](https://github.com/Lemon4ksan/goose-wing/issues/824)) ([#60](https://github.com/Lemon4ksan/goose-wing/issues/60)) ([aaad609](https://github.com/Lemon4ksan/goose-wing/commit/aaad60914d4a42eb1e432be12d307b34713a780a))
* **server,h3,conformance:** enable QUIC v2 on reactor and update h3spec/netem/blackbox harnesses ([d05db6b](https://github.com/Lemon4ksan/goose-wing/commit/d05db6bcd7c366160549d255d6ed18603c0f2084))
* **server:** preserve and reset req.is_https across reused H1/H2 requests ([#880](https://github.com/Lemon4ksan/goose-wing/issues/880), [#881](https://github.com/Lemon4ksan/goose-wing/issues/881)) ([7c86136](https://github.com/Lemon4ksan/goose-wing/commit/7c86136e98770f1339b4a662bf090ecbd3649b8a))
* **shim:** cap OpenSSL wbio pending bytes at 64 KiB and export ctx set_groups hooks ([ebb8311](https://github.com/Lemon4ksan/goose-wing/commit/ebb8311299b61036d8e68ee208956f2d26fd4e0c))
* **shim:** reject wing_tls_server_ctx_set_groups after server ctx is published ([b247a54](https://github.com/Lemon4ksan/goose-wing/commit/b247a54d17f84830849078eb5fdc447251cc501b))
* **tls,client,auth,security,dns,bench:** fix X.509 cycle/SPKI, QUIC TLS wipe/empty cert, mTLS binding, JWKS/CORS/DNS, and bench JwksKey ([c3cbb8d](https://github.com/Lemon4ksan/goose-wing/commit/c3cbb8d945c30c4e945cd752ac4ee209dc306519))
* **tls,docs:** remove 21 redundant casts and bump README imports to v0.6.0 ([#58](https://github.com/Lemon4ksan/goose-wing/issues/58)) ([db898b6](https://github.com/Lemon4ksan/goose-wing/commit/db898b6f2d3dddaf8936907499fcd00f1eb18836))
* **tls:** &gt;4 KiB ClientHello spill, read_app fatal alerts, -20 MB PureTlsSlot, O(1) IO freelist, RFC 8446 alerts, and allowed_groups ([ef5973b](https://github.com/Lemon4ksan/goose-wing/commit/ef5973b7b334f1c9e813c1f2105fcdd4180c1fa5))


### Performance Improvements

* **bytes,spsc:** 64-bit SWAR byteset &lt;=4 fast path, unified handle liveness in spsc.c, release-ordered wing_ht_release (-18L C) ([f3795ce](https://github.com/Lemon4ksan/goose-wing/commit/f3795ce2fe30b0235bb84defa9786888238228df))
* **cookie:** shrink CanonicalCookie, add 256-bucket domain hash index, and fast-path PSL/Set-Cookie ([aab8cb9](https://github.com/Lemon4ksan/goose-wing/commit/aab8cb9c39544d97863a1f96fa2a93c2041dc666))
* **core/bytes:** vectorize ASCII case/trim/search SWAR and fix [#15](https://github.com/Lemon4ksan/goose-wing/issues/15)/[#18](https://github.com/Lemon4ksan/goose-wing/issues/18)/[#20](https://github.com/Lemon4ksan/goose-wing/issues/20) ([2bd08b3](https://github.com/Lemon4ksan/goose-wing/commit/2bd08b30e8cf5f76442585a2f95624cdfa5b86bc))
* **core/compress:** pure-Goose Deflate L1, 2-level Inflate, Zstd/Brotli 4K fast paths (-481L C) ([cd7e514](https://github.com/Lemon4ksan/goose-wing/commit/cd7e51417163d0f5b532fcdd3140ed1b7b424358))
* **crypto,auth:** add pure 0-BCE Goose Fe9 Ed25519/X25519 engine and fix DPoP double basepoint mult ([30a0484](https://github.com/Lemon4ksan/goose-wing/commit/30a04845f6728bfd79e0d1eb18ba66a467d6d3fc))
* **crypto,tls,quic:** bound stack scrubs, pure-Goose HKDF, fast zeroize (-20L C) ([f649aca](https://github.com/Lemon4ksan/goose-wing/commit/f649aca057f9376a45deb0f5b8e201216a1b4bba))
* **crypto:** bound volatile stack scrubs on P-384 and P-256 EC operations ([19df363](https://github.com/Lemon4ksan/goose-wing/commit/19df36380a212ceb6d2edd6a70e45f200e5f00d8))
* **dns:** add in-place parse_response_into and single-pass wire name encoder ([2da4932](https://github.com/Lemon4ksan/goose-wing/commit/2da493269ba702a9e15dd7318df5e90bb04e0e29))
* **h1:** single-pass SWAR request/chunked parser and fast response serializer ([f586658](https://github.com/Lemon4ksan/goose-wing/commit/f586658bfb5f95c232091ea0b11c046a721c288f))
* **http/cache:** add zero-copy lookup_into, slim LookupMeta, and single-pass canonical URL hash ([b862c63](https://github.com/Lemon4ksan/goose-wing/commit/b862c630c5588e22ef53d50095e0860dc097f58f))
* **http:** masked-word header MPH, direct slot dispatch, and fast HeaderMap ([28c484a](https://github.com/Lemon4ksan/goose-wing/commit/28c484af5509be6b474229ff4f7f56ddc408859a))
* **http:** zero-copy SFV bare-value params, in-place reuse, and bounds fix ([09c84e0](https://github.com/Lemon4ksan/goose-wing/commit/09c84e0531a010b6cb7cfe79b6eecda9eb00b3ea))
* **huffman,hpack:** Variant-4 64-bit Huffman, 128-slot static MPH, 64-bit SWAR hash, and O(1) counting filter ([240160b](https://github.com/Lemon4ksan/goose-wing/commit/240160bb18504bb40e063a7869cc6d9485adf3ba))
* **nest,huffman,hpack,qpack,h2,h3:** zero-copy Nest acquire_with, 12-bit Huffman LUT, eviction-aware HPACK undo, O(1) edge turns, and [#36](https://github.com/Lemon4ksan/goose-wing/issues/36)/[#81](https://github.com/Lemon4ksan/goose-wing/issues/81) H2 fixes ([2ddfcc2](https://github.com/Lemon4ksan/goose-wing/commit/2ddfcc2c53440ddbbf2d0e62320890385cb93578))
* **net,shim:** lock-free O(1) hash UpstreamPool and mutex-free Linux epoll udata ([f46986e](https://github.com/Lemon4ksan/goose-wing/commit/f46986eebc632dbcfce0105469f5ff2a18f077b9))
* **proxy:** single-pass header filter, O(1) Connection tokens, and direct H1 wire serialization ([0ec07a1](https://github.com/Lemon4ksan/goose-wing/commit/0ec07a1dc98be9465308e4d3b3916df28b09c059))
* **psl,cookie:** hierarchical register-blocked Bloom filters, exact TLD bitsets, 4-way 2LD cache, and root-jump DAFSA ([240889d](https://github.com/Lemon4ksan/goose-wing/commit/240889d960be233b5852a75798089f05cd743516))
* **qpack:** 128-slot static MPH, tiered stack scratch, SWAR validators, and static-index fast paths ([f8da3c0](https://github.com/Lemon4ksan/goose-wing/commit/f8da3c0fe967309dec674710c8ca69fa59c5ec7c))
* **server:** pack SoAConnTable and ReactorWorkerContext columns (-31 data stacks) ([cd8ef55](https://github.com/Lemon4ksan/goose-wing/commit/cd8ef55653ba5e81a136306db7d3e79b2c3c80d8))
* **server:** use append_validated_header and skip redundant HeaderMap clears ([290ba26](https://github.com/Lemon4ksan/goose-wing/commit/290ba263bcbf080ef3aaacfbda42c7a334a39912))
* **server:** zero-copy L0 static reply, in-place route cache, SoA sweep, and [#17](https://github.com/Lemon4ksan/goose-wing/issues/17)/[#36](https://github.com/Lemon4ksan/goose-wing/issues/36) fixes ([a059707](https://github.com/Lemon4ksan/goose-wing/commit/a059707ed75bf05598ff1cf9c92da1c2ff5ee30e))
* **spar:** 64-slot MPH header dispatch, SWAR single-pass H1 parse, and SSE2 bitmask span-coalescing forwarding ([189a9cc](https://github.com/Lemon4ksan/goose-wing/commit/189a9cccb84d027ad7f28a8d25f52e5af06bdc7e))
* **spar:** single-pass SWAR H1 parser, masked Quill dispatch, Bloom LUT, and in-place proxy reset ([ec14db6](https://github.com/Lemon4ksan/goose-wing/commit/ec14db631703f301d4335621622e28470baffefa))
* **tls:** 32B SSE2 record span copy and zero-copy in-place prepared AES-GCM sealing ([c06a6b0](https://github.com/Lemon4ksan/goose-wing/commit/c06a6b046d36eae6d256ebefba8de1c5d4e84588))
* **url:** LUT/SWAR URL parser, direct IPv6 codec, and pure-ASCII IDNA fast path ([5a6ed17](https://github.com/Lemon4ksan/goose-wing/commit/5a6ed17d1ec858ade06ee55b6357274a4f030af6))

## [0.6.0](https://github.com/Lemon4ksan/goose-wing/compare/v0.5.0...v0.6.0) (2026-12-25)


### ⚠ BREAKING CHANGES

* Removed legacy globals g_default_reactor and g_reactor_chunk and legacy wrappers alloc_reactor_h2_session, free_reactor_h2_session, ensure_h2_session, and release_h2_session from wing_server. alloc_temp_h2_session now requires state: server_internal::ReactorState&.

### Features

* remove legacy g_default_reactor, reach 0 smells, group 22 high-arity fns ([#57](https://github.com/Lemon4ksan/goose-wing/issues/57)) ([8687ff2](https://github.com/Lemon4ksan/goose-wing/commit/8687ff2f4fe905944c3888040a7e48ea7a8df814))


### Bug Fixes

* resolve RFC audit discrepancies across protocol packages ([#50](https://github.com/Lemon4ksan/goose-wing/issues/50)) ([7bc9fb7](https://github.com/Lemon4ksan/goose-wing/commit/7bc9fb7810b0f6eedd40784428baa374e421d936))
* **spar:** keep HEAD responses bodyless and clean up audit paths ([#836](https://github.com/Lemon4ksan/goose-wing/issues/836)) ([#48](https://github.com/Lemon4ksan/goose-wing/issues/48)) ([8de2c4c](https://github.com/Lemon4ksan/goose-wing/commit/8de2c4c4da7d4f3c8c31ee5f3372fa6a1a78ab31))

## [0.5.0](https://github.com/Lemon4ksan/goose-wing/compare/v0.4.0...v0.5.0) (2026-12-22)


### Features

* **spar,logbook,tls:** add spar slice, logbook docs, flights pilot, and fix [#666](https://github.com/Lemon4ksan/goose-wing/issues/666) ([#41](https://github.com/Lemon4ksan/goose-wing/issues/41)) ([3f1a8c0](https://github.com/Lemon4ksan/goose-wing/commit/3f1a8c0ea4b3590e65b51a6d06d83f3969c7a6b8))
* **tls,server,quic:** add server OCSP stapling, optional mTLS, and peer cert chain DER ([#39](https://github.com/Lemon4ksan/goose-wing/issues/39)) ([0b9dbd7](https://github.com/Lemon4ksan/goose-wing/commit/0b9dbd736a674f75313746d789d444303714cabb))
* **verify,isolation,core:** module isolation, DAG decoupling, hiss v0.4.0 Lean proofs, and goose2rfc bridge ([#42](https://github.com/Lemon4ksan/goose-wing/issues/42)) ([cd39d93](https://github.com/Lemon4ksan/goose-wing/commit/cd39d931249b076d4287ed9e6af90bc35a0608f5))
* **verify:** expand Lean 4 proofs to 395 theorems and fix gcra/cache/wire/quic bugs ([#43](https://github.com/Lemon4ksan/goose-wing/issues/43)) ([f42f644](https://github.com/Lemon4ksan/goose-wing/commit/f42f644c255cc3338ec65d53fce11d325752a39a))


### Bug Fixes

* **security:** resolve 32 of 34 code-scanning alerts ([#705](https://github.com/Lemon4ksan/goose-wing/issues/705)-[#740](https://github.com/Lemon4ksan/goose-wing/issues/740)) across client/core/grpc/http/net ([#45](https://github.com/Lemon4ksan/goose-wing/issues/45)) ([c5cdcfe](https://github.com/Lemon4ksan/goose-wing/commit/c5cdcfedcc234df438d7c36ecb88d3c24607eab7))
* **tls,http2,server,security:** unlock pure TLS records, cap H2 PING flood, and apply audit fixes ([#47](https://github.com/Lemon4ksan/goose-wing/issues/47)) ([920eb99](https://github.com/Lemon4ksan/goose-wing/commit/920eb997a59a2f172d3a992494cd032c8a7f071b))


### Performance Improvements

* **h1,server:** lean wing_h1 reactor and wing_server optimizations vs goose-http ([#46](https://github.com/Lemon4ksan/goose-wing/issues/46)) ([df9c920](https://github.com/Lemon4ksan/goose-wing/commit/df9c920efbb5b557ab406ea031c5fa583795e526))

## [0.4.0](https://github.com/Lemon4ksan/goose-wing/compare/v0.3.0...v0.4.0) (2026-12-17)


### ⚠ BREAKING CHANGES

* Replaced inline trust-anchor/CRL buffers inside `TlsBackendConfig`, `ClientHandshakeConfig`, `ServerHandshakeConfig`, and `ClientConfig` with lightweight pooled handles (`TrustStoreHandle` and `CrlHandle`). Callers configuring custom trust anchors or CRLs must now register them via the handle pool helpers (e.g. `client::add_trust_anchor_cert_der`, `tls::create_trust_store`, `tls::create_crl_store`) instead of populating inline byte arrays on config structs.

### Features

* **quic,crypto,client:** add BLAKE3, TLS EKM WebSocket hooks, QAD, and n0 NAT traversal ([#29](https://github.com/Lemon4ksan/goose-wing/issues/29)) ([e2da10c](https://github.com/Lemon4ksan/goose-wing/commit/e2da10cbf2bd075d8900432eb92b71f2fb91e1e1))
* **quic:** add per-stream RESET_STREAM and STOP_SENDING TX APIs ([#34](https://github.com/Lemon4ksan/goose-wing/issues/34)) ([0aa4654](https://github.com/Lemon4ksan/goose-wing/commit/0aa46549aa2054af41d1dfc6705f2d4029e36e5e))
* **quic:** add RFC 9221 DATAGRAM and Multipath QUIC endpoint support ([#31](https://github.com/Lemon4ksan/goose-wing/issues/31)) ([7c2b3e9](https://github.com/Lemon4ksan/goose-wing/commit/7c2b3e9f1ab7a4ab1ea54cbaf97c7985bd186ca7))
* **tls,crypto,http2:** add shared TLS contexts, SIMD crypto fast paths, and lazy slot release ([#26](https://github.com/Lemon4ksan/goose-wing/issues/26)) ([55516db](https://github.com/Lemon4ksan/goose-wing/commit/55516dbe0bec75f929dd406b094217dc0c9f85ce))
* **tls,quic:** add RFC 7250 RPK auth and bidirectional QuicEndpoint ([#27](https://github.com/Lemon4ksan/goose-wing/issues/27)) ([b09bf28](https://github.com/Lemon4ksan/goose-wing/commit/b09bf28a8466dc5f368d72ca4889d94b232fb49f))
* **tls,quic:** support server X25519MLKEM768 hybrid KEX and selected group query ([#28](https://github.com/Lemon4ksan/goose-wing/issues/28)) ([55aca54](https://github.com/Lemon4ksan/goose-wing/commit/55aca54689454c810d1e0873181bb049e9f98199))
* **wing:** close subsystem cut corners, harden interop/CI gates, and enforce 0-BCE ([#36](https://github.com/Lemon4ksan/goose-wing/issues/36)) ([a82c1b4](https://github.com/Lemon4ksan/goose-wing/commit/a82c1b4c06083addfe17e2243734a091d45b5a7e))


### Bug Fixes

* **core,crypto,compress,http,http3,quic,net,shim:** resolve code-scanning alerts ([#30](https://github.com/Lemon4ksan/goose-wing/issues/30)) ([20b09ef](https://github.com/Lemon4ksan/goose-wing/commit/20b09efdfa35df90e3c04a019254d2ba24c9c980))
* resolve code scanning security alerts [#170](https://github.com/Lemon4ksan/goose-wing/issues/170) and [#195](https://github.com/Lemon4ksan/goose-wing/issues/195)-[#219](https://github.com/Lemon4ksan/goose-wing/issues/219) ([#23](https://github.com/Lemon4ksan/goose-wing/issues/23)) ([dd78326](https://github.com/Lemon4ksan/goose-wing/commit/dd7832613a55fbf91f4148b27b805c35cb6f3364))
* **security:** resolve open code scanning alerts and enforce 0-BCE gate ([#35](https://github.com/Lemon4ksan/goose-wing/issues/35)) ([1b798a1](https://github.com/Lemon4ksan/goose-wing/commit/1b798a17792ce81da7c81c272f8b06dbe7d0d97c))
* **tests,ci:** update QUIC ECN/migration LIT assertions and harden Dockerfile apt mirror fallback ([d7c7bdf](https://github.com/Lemon4ksan/goose-wing/commit/d7c7bdfe45b0cb8a79351fc464cfb81cee5e3079))
* **tls,security,quic,server:** resolve PR [#38](https://github.com/Lemon4ksan/goose-wing/issues/38) CI failures (QUIC handle retain, DAG, 0-BCE, LIT) ([bb6e691](https://github.com/Lemon4ksan/goose-wing/commit/bb6e691cb59fff899e2f10725263096421828ac7))


### Performance Improvements

* eliminate all kept BCE checks, clear all SLOC smells, and lazily allocate DPDK/HPACK slots ([#32](https://github.com/Lemon4ksan/goose-wing/issues/32)) ([82a1e13](https://github.com/Lemon4ksan/goose-wing/commit/82a1e1372d428d9453658f988cbaaf1a52bcc489))
* evolve Waves 0-3 hot paths and save 58-scope RDTSC baseline ([#24](https://github.com/Lemon4ksan/goose-wing/issues/24)) ([5341d25](https://github.com/Lemon4ksan/goose-wing/commit/5341d258c59f86a780e3aaf54f067652ff65665f))
* v0.4.0 readiness (RIO/codec/H2 mux speed, TrustStoreHandle, 0 smells, 63 alerts) ([97b4edc](https://github.com/Lemon4ksan/goose-wing/commit/97b4edcadcd6c2cf98cc9f22854702ea1be491b4))

## [0.3.0](https://github.com/Lemon4ksan/goose-wing/compare/v0.2.0...v0.3.0) (2026-12-04)


### ⚠ BREAKING CHANGES

* All goose-wing module namespaces now use the wing_* prefix (for example, wing_core, wing_http, wing_net, wing_dns, wing_tls, wing_server, wing_client, wing_h1). Callers can use wing_* directly or add file-local aliases such as 'namespace http = wing_http;'.
* Shared RFC/crypto primitives moved to their owning Layer-0 namespaces (rfc::is_public_suffix, rfc::FirstPartyURLPolicy, rfc::H3Settings, rfc::huff_*/hpack_encode_int/hpack_decode_int, rfc::encode_varint/decode_varint/decode_varint_cursor, core::hpke_*/HpkeContext, http::RangeResumeTracker, http2::hpack_enc_slot/hpack_dec_slot).

### Features

* **client,core:** add unlimited_response_stream and PageRingBuffer 1W/NR DVR mode ([d1bde9a](https://github.com/Lemon4ksan/goose-wing/commit/d1bde9abbae4ed53a55c446afa3e67648704f740))
* **client,http3,tls:** wire live encrypted HTTP/3 over QUIC v1 into client::Session ([571635e](https://github.com/Lemon4ksan/goose-wing/commit/571635ed914ff0756e1c1f7e126750f8ef02e434))
* **client:** add endpoint, query_endpoint, and body_endpoint contract helpers ([44b1c33](https://github.com/Lemon4ksan/goose-wing/commit/44b1c33da445c66a35d104e6d831c224b6c98f93))
* **client:** add live incremental ResponseStream and in-flight AbortSignal ([ec7dd38](https://github.com/Lemon4ksan/goose-wing/commit/ec7dd38b7b4c4de20b778d3224483a8dd1f4fe78))
* **http,dns,client:** expand HstsCache to 256 SoA entries and add RFC 7858 DoT ([eba2480](https://github.com/Lemon4ksan/goose-wing/commit/eba2480f983cadcb5b96f0ba66497ff917df223d))
* **tls:** wire RFC 6962 CT/SCT verification and Chromium log registry into PureGoose TLS ([9fcc13b](https://github.com/Lemon4ksan/goose-wing/commit/9fcc13b2671d870534b1097eaeef0a423b84810d))


### Bug Fixes

* **ci:** copy tcclib beside goose binary and declare crypto in use_h1 smoke ([aa5da6a](https://github.com/Lemon4ksan/goose-wing/commit/aa5da6ad55c3fd7fb5dcd4b53c39842d619b6808))
* **ci:** declare goose-crypto in wing_h1 and fix goosemarklint §5.1 check ([88da74e](https://github.com/Lemon4ksan/goose-wing/commit/88da74e93e5961f80c68d9b72737647502a78876))
* **client,cookie:** resolve remaining security alerts ([#176](https://github.com/Lemon4ksan/goose-wing/issues/176)-[#182](https://github.com/Lemon4ksan/goose-wing/issues/182)) ([3d16f9b](https://github.com/Lemon4ksan/goose-wing/commit/3d16f9ba48f38f8578c5acf692601f2eee6b166d))
* **client,http2:** raise H2 CONTINUATION buffer to 64 KiB and avoid per-frame state copy ([a785e47](https://github.com/Lemon4ksan/goose-wing/commit/a785e47fd1452c3a3cb2e4995db069c6de530706))
* **core,auth:** mark swar_to_lower_64 checkfree and type DPoP nonce slice const u8[:] ([4e95e3e](https://github.com/Lemon4ksan/goose-wing/commit/4e95e3ef23520c075203fb323acaeef750e6a4f6))
* **core:** preserve post-increment non-zero wrap semantics in next_generation ([d943e35](https://github.com/Lemon4ksan/goose-wing/commit/d943e35714f47f2ba99ee8f2a66a47158f42ebf4))
* **crypto,tls,docker:** make post-sign self-verification constant-time and add apt mirror retries ([#9](https://github.com/Lemon4ksan/goose-wing/issues/9)) ([4e69dd3](https://github.com/Lemon4ksan/goose-wing/commit/4e69dd3ee7a2bc267249b78390726a241755c29d))
* **dns:** prove checkfree slice bounds in parse_ipv6_hints ([3a76785](https://github.com/Lemon4ksan/goose-wing/commit/3a76785d14e4107c1a13bd79cca1b75795b1fde3))
* **http,net,http3,proxy:** resolve 70 code-scanning alerts ([#103](https://github.com/Lemon4ksan/goose-wing/issues/103)-[#172](https://github.com/Lemon4ksan/goose-wing/issues/172)) ([5ea88cf](https://github.com/Lemon4ksan/goose-wing/commit/5ea88cf0bb81f2787fa0d6ee82649044146aa492))
* **security,tls,wire:** enforce SSRF port/metadata policy, reject TLS truncation EOF, and frame H1 chunked/1xx/EOF bodies ([e4ec854](https://github.com/Lemon4ksan/goose-wing/commit/e4ec854db6b51a06662569875c7bf4d362760eae))
* **security:** resolve all 31 code-scanning alerts across h1, grpc, client, cookie, and core ([92d9e22](https://github.com/Lemon4ksan/goose-wing/commit/92d9e22bd0d6a234c3de0e5a0ceab4b4798207dd))
* **server,ci:** check wire_out capacity in serve_static_mmap_file and batch Autobahn compose runs ([ddbc263](https://github.com/Lemon4ksan/goose-wing/commit/ddbc263e937a2b2d60ecec5f054495fca2b6a5f9))
* **shim:** make clang-format config and rio.c compatible with clang-format 18+ ([9802bf9](https://github.com/Lemon4ksan/goose-wing/commit/9802bf933f3d0269e4f1a2c262c855039b86d9a1))


### Performance Improvements

* **compress:** add RDTSC codec benchmarks, shrink 4-stream Huffman, and clean hot-loop smells ([42cb761](https://github.com/Lemon4ksan/goose-wing/commit/42cb76153792f62bd6c8c42820207308bb20395b))
* **crypto:** upgrade to SorinS/goose-crypto@v0.9.8 zero-alloc _into APIs ([dcaee71](https://github.com/Lemon4ksan/goose-wing/commit/dcaee71652dd73395ebc1bfbb14aedd9e8917be6))
* **headers,search:** add O(1) well-known header hash, SWAR line-end scan, and BCE-clean search loops ([85dd546](https://github.com/Lemon4ksan/goose-wing/commit/85dd546c3a5995911ffb299e2cf2885751c19f73))
* **sloc:** collapse manual resets/tables and strip hot-loop sat and multiret-inline smells ([ce18b77](https://github.com/Lemon4ksan/goose-wing/commit/ce18b77de26400d025fd23f86243445ea8945f5f))


### Code Refactoring

* decouple protocol layers into strict SOLID DAG with zero-overhead composition ([c726c94](https://github.com/Lemon4ksan/goose-wing/commit/c726c9453c00a11697ad104b30784ef7ff0f2b5a))
* prefix all exported namespaces with wing_* and alias internally ([9b2d8ff](https://github.com/Lemon4ksan/goose-wing/commit/9b2d8ffffc49be11226a829104d871abb7f2119a))

## [0.2.0](https://github.com/Lemon4ksan/goose-wing/compare/v0.1.0...v0.2.0) (2026-11-30)


### Bug Fixes

* **auth,http,fuzz:** guard float narrowing casts in debug builds and refine fuzzer tooling ([#3](https://github.com/Lemon4ksan/goose-wing/issues/3)) ([4936d2f](https://github.com/Lemon4ksan/goose-wing/commit/4936d2f17bba904ac802a71cc9ecdc763317393e))
* **brotli,client:** fix RFC 7932 multi-block br decode and OverflowArena spill regressions ([7c7f007](https://github.com/Lemon4ksan/goose-wing/commit/7c7f0075fc2e95cc85c015616929ea7d59a0050a))
* **client,http,security,auth:** enforce OverflowArena headers in CORP, digest, redirect, and auth stages ([fc5132e](https://github.com/Lemon4ksan/goose-wing/commit/fc5132e3cbc1048a9ff5eb5bde575f3ebc354210))
* **client,tls:** wire 64KB OverflowArena headers, cache-only Schannel revocation, O(N) H2 body append, and OS DNS cache ([116905d](https://github.com/Lemon4ksan/goose-wing/commit/116905d8285bf332e255815da4ea3b47b452d50f))
* **core:** remediate compress, crypto, math, time, and URL security alerts ([#7](https://github.com/Lemon4ksan/goose-wing/issues/7)) ([b7b511a](https://github.com/Lemon4ksan/goose-wing/commit/b7b511a71d990f7e4827aa8e0f254e9e11591b90))
* **fuzz:** make URL diffs composable, feed full evolved+vendor corpora, and cache diff binaries ([37686aa](https://github.com/Lemon4ksan/goose-wing/commit/37686aad469fa9483777638b1625c1f2f456f9b8))
* **security,protocol:** remediate Wave 4 audit findings for 0.1.1 ([#2](https://github.com/Lemon4ksan/goose-wing/issues/2)) ([22e842f](https://github.com/Lemon4ksan/goose-wing/commit/22e842f3f9b5fd0f86b4a6f90746639018429289))
* **security:** remediate Code Scanning alerts [#11](https://github.com/Lemon4ksan/goose-wing/issues/11)-[#16](https://github.com/Lemon4ksan/goose-wing/issues/16) and cap heavy crypto_pk_kem fuzz seeds ([#6](https://github.com/Lemon4ksan/goose-wing/issues/6)) ([0a41c1d](https://github.com/Lemon4ksan/goose-wing/commit/0a41c1d9bf1d5ff19fea7dbc490fa419904e6064))
* **server,client,shim,http,http2,http3,quic,tls:** remediate Wave 5 audit findings ([#5](https://github.com/Lemon4ksan/goose-wing/issues/5)) ([156b740](https://github.com/Lemon4ksan/goose-wing/commit/156b740aa1f38d9fcdfd155ad8a43ef59d869d6d))
* **url:** delegate normalize_http_target_uri to parse_url_view, bound fuzz decompressors, and fix SIM102 ([2ec48dc](https://github.com/Lemon4ksan/goose-wing/commit/2ec48dcd589b898bc6579c236770ca0f65713967))

## 0.1.0 (2026-11-28)


### ⚠ BREAKING CHANGES

* **pipeline:** harden server CORS/JWT/claims, client clock/TLS/WS/Digest, and CSPRNG fail-closed
* **security:** harden HPKE roles, CryptoJar, CSRF, Privacy Pass, SSRF, GCRA, and RFC 9421/9530
* **auth:** harden DPoP, PKCE, Digest SHA-512-256, JWT/JWE/JWK/JWKS, and OAuth
* **quic:** verify Retry tags, isolate 0-RTT keys, add KeyUpdate, and enforce AEAD limits
* **crypto:** harden core primitives, C shims, ML-KEM-768, and CT tooling
* **wing,core,http,net,server,client:** `core::get_query_param_fast` now returns `core::QueryParamMatch` instead of `(bool, bool)`, and downstream consumers of `wing` import `core` as `wing.core` rather than a separate package.
* **wing:** split Wave 3 packages (http, net, tls, client, server) into public and internal namespaces
* **server,fingerprint:** make header memoization opt-in, expand
* modernize all 19 modules with UFCS, errdefer rollback, and zero dead code
* **wire,client,server:** Request.headers, Response.headers, and Response.sent_headers now use HeaderMap instead of HeaderItem[..32]; HeaderItem and http/h2_framer.goose have been removed.
* Protocol-mandated RFC constants across HTTP/1.1, HTTP/2, HTTP/3, QUIC, TLS 1.3, WebSocket, and gRPC now reside exclusively in namespace rfc (rfc::*), while implementation-chosen tuning limits remain in wing and wire.
* **test:** migrate test framework to goose-lit and move baseline to .lit/
* **protocol:** Encapsulate HTTP/2, HTTP/3, QUIC, and low-level TLS wire framing, HPACK/QPACK codecs, and connection state machines into namespace internal to protect the future v1 public API stability. Public wing:: now exposes only high-level application abstractions (Client, Server, Session, HeaderMap, Request, Response, Router, WebSocket, TlsStream).

### Features

* add unified H1/H2/H3 streaming backpressure and pluggable TLS backend ([586b137](https://github.com/Lemon4ksan/goose-wing/commit/586b137da80077cd5864b6b37ebf95509daaaa3f))
* add virtual duplex transport, streaming L7 digest pipeline, UFCS crypto injection, dynamic PSO bindings, and service layers ([e5dd817](https://github.com/Lemon4ksan/goose-wing/commit/e5dd817c62b6802b99329d0126859c1c02cd372d))
* add zed lsp settings ([5a3db8c](https://github.com/Lemon4ksan/goose-wing/commit/5a3db8c489547a097fd043e8833d17b9e61c3637))
* **arch:** enforce const u8[:] lingua franca and value returns over out-parameters ([7aa01e6](https://github.com/Lemon4ksan/goose-wing/commit/7aa01e683c3c394ad0dbdc6b0aa89c01fec6fb07))
* **auth:** add DPoP replay cache, SSRF protection, DoS bounds, and key zeroization ([3f912c8](https://github.com/Lemon4ksan/goose-wing/commit/3f912c8f4df29c23ce3f47e20d42cba2ff133ffe))
* **c-abi:** add fundamental types header include/wing/types.h ([6d40bd3](https://github.com/Lemon4ksan/goose-wing/commit/6d40bd3e1732a89351581f010f691a547918f3f4))
* **c-abi:** add subsystem C99 headers and umbrella wing.h ([836b184](https://github.com/Lemon4ksan/goose-wing/commit/836b1840692fb79add8b4d8373415ce7d8525f2c))
* **c-abi:** export AEAD ciphers, zero-copy cookie spans, and TLS record APIs to C headers ([c755b74](https://github.com/Lemon4ksan/goose-wing/commit/c755b74556bf8f815cbd251a3575338580d2f745))
* **cli,brotli:** add standalone wing curl/serve CLI, full RFC 7932 ([31d6539](https://github.com/Lemon4ksan/goose-wing/commit/31d65398e0de1edb6775b834dfae020610c3d1c5))
* **client,net:** expose full TLS, mTLS, ALPN, timeout, DNS override, proxy, and HTTP knobs ([120d1f3](https://github.com/Lemon4ksan/goose-wing/commit/120d1f37617ecce0e16fcc65b0a1e4d5f8594b58))
* **client,realtime,server,crypto:** add live dial_ws/dial_sse, ws_accept_transport, pre-101 WS auth hook, and aes256_decrypt_block ([f542b50](https://github.com/Lemon4ksan/goose-wing/commit/f542b504e553efe002d28795ed65123d85c625de))
* **client:** add live RFC 8555 ACME v2 HTTP-01 client with badNonce retry ([11bc5ab](https://github.com/Lemon4ksan/goose-wing/commit/11bc5ab787d38b4bc450cf9ce3d87bea0f784bf9))
* **client:** implement end-to-end helpers for priority, signatures, and iovec server dispatch ([57d7e2b](https://github.com/Lemon4ksan/goose-wing/commit/57d7e2b3efb2dca3740989431dfb258aef0ab7be))
* **cookie:** add zero-copy CookieSpan cursor iterator ([ab03b28](https://github.com/Lemon4ksan/goose-wing/commit/ab03b28987be835fe7d0a19b02ba81a0e45d5bd8))
* **cookie:** implement Mozilla PSL rules database with canonical case folding ([a57e1cd](https://github.com/Lemon4ksan/goose-wing/commit/a57e1cde0af905e2147deb489e06e118c7f9010b))
* **core,h1:** add core::csprng_fill and modular wing_h1 Vulkan HTTP/1.1 pipeline ([b311010](https://github.com/Lemon4ksan/goose-wing/commit/b3110108c6b3f9353c9d27c90b4c59cff0c6c9bf))
* **core,http,client,server:** add recursive JSON/query reflection, Opt&lt;T&gt;, and contract endpoint helpers ([a373a84](https://github.com/Lemon4ksan/goose-wing/commit/a373a840089048568d7e7f7225903f48bbc60349))
* **core,http,client,server:** add Secret, DTO binding, server app/reply, and session helpers ([1181992](https://github.com/Lemon4ksan/goose-wing/commit/1181992c9eb11dd0f31ae34fa0b06969c8856e12))
* **core,net,http2:** add zero-heap FlatIndexBucket with GetOrPut and wire O(1) lookups ([1e1729e](https://github.com/Lemon4ksan/goose-wing/commit/1e1729e3cef860d2c801f4717cef022ab3b34f3e))
* **core,net,quic,http2:** extract bitmask/bitset and saturating TokenBucket primitives ([94928e3](https://github.com/Lemon4ksan/goose-wing/commit/94928e3a94c234de99668e1a2c089dc9de3cc8f9))
* **core,net,security,server,tls:** add dual-stack sockets, CIDR/SSRF, SOCKS4a/5 codecs, io_uring poller, and cert chain encoding ([7843551](https://github.com/Lemon4ksan/goose-wing/commit/7843551218ab246d9a256138f79c11df9f4bbd21))
* **core,net,server,realtime:** move TickTimerWheel to core and add RingCursor and FreeIndexList ([ad867aa](https://github.com/Lemon4ksan/goose-wing/commit/ad867aa38d0bcc92dc28bff3b6ad7e8a985078be))
* **core,net:** add single-seed deterministic simulation testing (DST) engine ([a0627f6](https://github.com/Lemon4ksan/goose-wing/commit/a0627f626046e5b4ffe7fe0273d9f89942fa67cf))
* **core,net:** add zero-shim UFCS async stream and reactor contract ([94e5300](https://github.com/Lemon4ksan/goose-wing/commit/94e5300f5f025c000b2662635540d0ab3eb45826))
* **core/crypto:** implement zero-alloc in-place and slice AEAD primitives ([2cc5168](https://github.com/Lemon4ksan/goose-wing/commit/2cc51680c53c8e3bcf6a1e75503da4132928e2e7))
* **core:** move ByteCursor and ByteBuilder to core/io and harden TLS record framing ([7c34d37](https://github.com/Lemon4ksan/goose-wing/commit/7c34d371448d2dfb0bf8548063087274ee6f3100))
* **driver:** add slice FFI for io_uring pbuf, Windows RIO AcceptEx/CQ, and kqueue ([5b32901](https://github.com/Lemon4ksan/goose-wing/commit/5b329010e37f74c563a40cd498fa32742f3927f2))
* **driver:** add zero-allocation L2 Ethernet/IPv4/IPv6/UDP codec for AF_XDP and DPDK ([400dd3c](https://github.com/Lemon4ksan/goose-wing/commit/400dd3cefabda9f51f61981638744e4c5c2ea455))
* **engine:** zero-cost oop over vulkan-style wire primitives ([2f71530](https://github.com/Lemon4ksan/goose-wing/commit/2f71530e67b467293fca20d0bd9529bef82b3594))
* **examples:** add Google OAuth 2.0 CLI flow with Google Drive and PKCE ([a4fdcb2](https://github.com/Lemon4ksan/goose-wing/commit/a4fdcb2bd6249c661373873da2858e353a290cce))
* extract canonical rfc namespace and integrate wire with wing primitives ([932b974](https://github.com/Lemon4ksan/goose-wing/commit/932b97476d7306d433231bcd5fea4f1835f9eb58))
* **fuzz,ci:** add constant-RAM and O(n) fuzzing gates, 23-target coverage, and cross-platform CI ([2f25cc9](https://github.com/Lemon4ksan/goose-wing/commit/2f25cc9e427fc541543bc27b568984971a5c7ef2))
* **fuzz:** add 4 post-audit targets, persistent SanCov daemon, and fix Zstd dict block guard ([412ad45](https://github.com/Lemon4ksan/goose-wing/commit/412ad45c8f1acf12b1f2b7f76637d58a600d10ad))
* **h3:** add sendmmsg batching in serve_h3 and AF_XDP/DPDK L2 pump in serve_h3_l2 ([8275695](https://github.com/Lemon4ksan/goose-wing/commit/8275695665d04f2186a711546a2b39acaa9e2760))
* **http,http2,proxy,server:** implement Wave 3 vendor audit features and optimizations ([590915e](https://github.com/Lemon4ksan/goose-wing/commit/590915e94ae678facb9ba7e092dbc4d575c8d43e))
* **http,proxy,http2,http3:** add 64KiB OverflowArena spill and zero-copy HeaderView ([a6a3d30](https://github.com/Lemon4ksan/goose-wing/commit/a6a3d30152d03ca415a232e7fa03f22d0abe6b4f))
* **http,server:** add DTO validate_code hook and compile-time api_route_count/api_owns_id ([7159247](https://github.com/Lemon4ksan/goose-wing/commit/715924760cd4161bf29dac6685978c4dd2950d19))
* **http,server:** add DTO validation wrappers and const-for API route tables ([4a91fd1](https://github.com/Lemon4ksan/goose-wing/commit/4a91fd14ab8266937dd0c9260bce85df12ff1d23))
* **http2:** add sans-IO streaming H2EdgeSession and edge conformance tests ([fa6ccf2](https://github.com/Lemon4ksan/goose-wing/commit/fa6ccf2e2b3d819bfed892afa0bee747d13b93d1))
* **http3:** add streaming H3EdgeSession, server preambles, and &gt;4KiB DATA support ([e398d45](https://github.com/Lemon4ksan/goose-wing/commit/e398d454ab100d3e3055403338b7371d85e910c4))
* **http:** add to_json, from_json_lenient, DOM path helpers, and JsonWriter ([7c3c1ec](https://github.com/Lemon4ksan/goose-wing/commit/7c3c1ecf88bdf8597ee257cfef87736c4a956efa))
* **http:** add zero-allocation HeaderMap next_header_value cursor iterator ([96385b5](https://github.com/Lemon4ksan/goose-wing/commit/96385b5c6bf3d1267b772ce469b0ba52e1b885ea))
* **http:** extend RFC 9421 HTTP message signatures with Ed25519 and response signing ([ef2f2e6](https://github.com/Lemon4ksan/goose-wing/commit/ef2f2e6d45b94b4a7fdf9a6ec0f63874516890dc))
* **http:** implement RFC 10008 QUERY method, RFC 10036 Incremental, and modern RFC updates ([5f14e8e](https://github.com/Lemon4ksan/goose-wing/commit/5f14e8ef2ae032ec94baf0e464f74e7f2c8f8df6))
* **http:** implement RFC 8941 and RFC 9651 Structured Field Values engine ([5e772be](https://github.com/Lemon4ksan/goose-wing/commit/5e772bea7dd62cd16d97bcb94d284ce18d70408c))
* **http:** implement RFC 9218 extensible HTTP priority across H2 and H3 ([efda646](https://github.com/Lemon4ksan/goose-wing/commit/efda646ed4c336a6a9389eb558090290defac526))
* **http:** implement RFC 9457 Problem Details, RFC 7239 Forwarded, and RFC 6585/7725/8470 status codes ([eb64ed2](https://github.com/Lemon4ksan/goose-wing/commit/eb64ed2b241c853a9b8b3b6cf56354bdd489d884))
* **http:** implement RFC 9530 digest fields, OAuth 2.1 strict PKCE, and zstd negotiation ([3ddc67b](https://github.com/Lemon4ksan/goose-wing/commit/3ddc67b1dc6f1737de795de787e8c53770fa0f5c))
* **http:** implement safe stack overflow fallback via root struct arena ([ef996ff](https://github.com/Lemon4ksan/goose-wing/commit/ef996ffa2c18839f67723e30942fa320c8ecae9a))
* implement Chromium networking pipeline parity and multi-component ([c9a23da](https://github.com/Lemon4ksan/goose-wing/commit/c9a23da6f9e961998ca51581ee9423a0ed06dda8))
* implement full transport, TLS 1.3, QUIC/HTTP3, reactor, and kernel-bypass roadmap ([da6aaf2](https://github.com/Lemon4ksan/goose-wing/commit/da6aaf2edd4cadaea0187f7a347fbfe279f5c99f))
* integrate .goosemarklint ([10208a9](https://github.com/Lemon4ksan/goose-wing/commit/10208a9ef94b532c7818cad541e8316108afe42c))
* integrate remaining protocol modules across client, cache, proxy, and server pipelines ([96bb552](https://github.com/Lemon4ksan/goose-wing/commit/96bb552fdba1454053101ec9ce68e01cc2870bda))
* **io,net,server:** add generic async TCP/Unix push host and request suspension reactor ([184034d](https://github.com/Lemon4ksan/goose-wing/commit/184034d689b60345453d77c5b8888a96d194040f))
* **io:** implement vectorized scatter/gather IoVecArray and tcp_sendv ([79f8c84](https://github.com/Lemon4ksan/goose-wing/commit/79f8c8494383b880b6b94370e84f6d085965485a))
* **lint:** add multi-line signature inspection, boolean trap, and timing side-channel detection ([69ac196](https://github.com/Lemon4ksan/goose-wing/commit/69ac196fefe83ca66f1fd30ffe7d3059070c041c))
* **lint:** enforce anti-aliasing, expanded parser contracts, and formatting geometry ([20bad07](https://github.com/Lemon4ksan/goose-wing/commit/20bad07eb55473dce5574c7d679593714c424e26))
* **net,client:** add resolve-then-connect IP primitives and close DNS-rebinding TOCTOU in SSRF guard ([8009c37](https://github.com/Lemon4ksan/goose-wing/commit/8009c372cee2b443a049de2845067175583f9e31))
* **net,tls:** add IPv6/DNS tcp_connect, non-blocking tcp_connect_poll, and OpenSSL IP SAN verification ([f8adaa0](https://github.com/Lemon4ksan/goose-wing/commit/f8adaa0e492a98900c115fc4d30b308e7431e724))
* **net:** add dual-stack IPv6 UDP bind/sendto and Poller UDP fd parity ([4d5f4bc](https://github.com/Lemon4ksan/goose-wing/commit/4d5f4bcd3df57120dabddfdc6385a3e4b3dbcf95))
* **net:** implement deterministic O(1) FreeSlotStack for reactor multiplexing ([8d273af](https://github.com/Lemon4ksan/goose-wing/commit/8d273af498620049adca3f2d3039e3202fbcfad7))
* **net:** implement non-blocking socket backpressure state machine ([dd700db](https://github.com/Lemon4ksan/goose-wing/commit/dd700db2aa4e3a4eb6d3e55e44882ecb88b04e8c))
* **net:** support IPv6 dual-stack listen and v4-mapped peer IP normalization ([54298a2](https://github.com/Lemon4ksan/goose-wing/commit/54298a2564a83ab3fbb4f22d03768c892e1940db))
* **net:** wire io_uring, kqueue, and WSAPoll/epoll readiness in Poller and WireQueue ([12705c6](https://github.com/Lemon4ksan/goose-wing/commit/12705c6d27cefcb08b77d890fded702e96995aa6))
* **perf,wire:** add AES-GCM Karatsuba shim, zero-churn HPACK, wire ([fd6c1cc](https://github.com/Lemon4ksan/goose-wing/commit/fd6c1cc8a564dbb514ab772d0dc3904a1658c82f))
* **perf:** hardware cycle-accurate pipeline profiler and server benchmark suite ([75428ca](https://github.com/Lemon4ksan/goose-wing/commit/75428ca2717760f6c21d2194ab48f284e4752005))
* **perf:** hardware virtual memory page-mirrored ring buffer and instant page recycling ([4d94bc5](https://github.com/Lemon4ksan/goose-wing/commit/4d94bc50050651fd1b5dd48a2a768a05892de7c6))
* **perf:** port cache-aligned spsc ring, minimal perfect header hash, and soa connection timer ([3503ee1](https://github.com/Lemon4ksan/goose-wing/commit/3503ee1a30a4d7019be5bc351f57e2532ed38475))
* **perf:** zero-copy header spans and mph presence bitmask in server pipeline ([d13805c](https://github.com/Lemon4ksan/goose-wing/commit/d13805c3bab08288469d52fcf6318b58eb4b29bb))
* **pipeline:** implement bitmask pipeline dispatch and pre-baked route PSOs ([4aae69a](https://github.com/Lemon4ksan/goose-wing/commit/4aae69a741835455923ab41d46cab3923eaaa6ed))
* port vendor RFC test suites, fix 8 protocol bugs, and unify server seams ([6c6ad03](https://github.com/Lemon4ksan/goose-wing/commit/6c6ad033531e09d7588150884c4a60059464d24a))
* **profiler:** add dynamic stage profiling engine, memory watermarks, and BenchSuite CLI ([a9332e9](https://github.com/Lemon4ksan/goose-wing/commit/a9332e9bb8ad542893a30f83344bf96b05643d20))
* **protocol:** harden wire invariants, lifecycle reclamation, and polarity matrices ([44f02d6](https://github.com/Lemon4ksan/goose-wing/commit/44f02d600cfd1ab228d5732c3f87653467ab56c2))
* **protocol:** implement RFC 9116 security.txt, RFC 9213 targeted cache-control, and mtls signed service ([ca2e5d1](https://github.com/Lemon4ksan/goose-wing/commit/ca2e5d1107b1a30e166586a8f1fef51de8f9030b))
* **protocol:** integrate RFC 10024 PQ hybrids, RFC 8879 Brotli certs, QUIC migration, DPLPMTUD, and H2 extensions ([a04092d](https://github.com/Lemon4ksan/goose-wing/commit/a04092d1e68fc6c589ca6c051df7e8084524f760))
* **proxy:** add keyed Ketama routing, smooth WRR, draining, and target lifecycle ([6185ee4](https://github.com/Lemon4ksan/goose-wing/commit/6185ee49c7fa4df060dd90c8062b1a91c75b8f8e))
* **proxy:** add L7 reverse proxy, load balancer, quic connection reactor, autobahn and benchmark suites ([0512e14](https://github.com/Lemon4ksan/goose-wing/commit/0512e14beebbb58b8936cc9d0374e7749f045691))
* **proxy:** add live HTTP/HTTPS health probe runner and slot unregistration ([303bc68](https://github.com/Lemon4ksan/goose-wing/commit/303bc68074153f98c3f978f95a5870941405e83d))
* **proxy:** add sans-IO opt-in HTTP/2 upstream multiplexer for gRPC, WAN fan-out, and bidi streaming ([e61ff68](https://github.com/Lemon4ksan/goose-wing/commit/e61ff687aa291044e233a6f4a11871eb8631dd9f))
* **proxy:** add streaming relay, &gt;16KiB requests, WebSocket/SSE headers, and upstream TLS ([7176a4a](https://github.com/Lemon4ksan/goose-wing/commit/7176a4a4477c2838c29c379cbedca9dd28e159aa))
* **proxy:** implement zero-alloc gcra rate limiter and active health checking ([1789eca](https://github.com/Lemon4ksan/goose-wing/commit/1789eca256cc2081d81acd2a593e5399528849c8))
* **quic,dst:** buffer out-of-order QUIC CRYPTO frames and close DST purity bypasses ([d345100](https://github.com/Lemon4ksan/goose-wing/commit/d3451002ce24eba3ff99d1bb817a363f65558bdb))
* **quic,http3:** implement Wave 2 vendor audit features and ([c3a26f8](https://github.com/Lemon4ksan/goose-wing/commit/c3a26f88d6b7532a4b9e852f64bddfe701d60820))
* **quic:** add sans-IO multi-client QuicServerEndpoint with DCID demux and TLS CRYPTO ([aff989f](https://github.com/Lemon4ksan/goose-wing/commit/aff989f1d1d02069dcb2c025ccf0883d4bdaee6f))
* **quic:** eliminate boolean traps in stream frame codecs using QuicStreamFlags ([8e14b37](https://github.com/Lemon4ksan/goose-wing/commit/8e14b3785dd47957ba59ac0e271a8e1e01b75a86))
* **quic:** implement rfc 9000 frame codecs, stream state machine, and flow control ([f2343d2](https://github.com/Lemon4ksan/goose-wing/commit/f2343d276ffbd8c22358286f96156ed729076c66))
* **quic:** implement RFC 9369 QUIC version 2 wire framing and salts ([62d81a5](https://github.com/Lemon4ksan/goose-wing/commit/62d81a5bcb45dd7d95ed7bcc1f2c8191bf04532d))
* **realtime,grpc,auth,cookie,net,compress:** implement Wave 4 vendor audit features and optimizations ([5d609c1](https://github.com/Lemon4ksan/goose-wing/commit/5d609c1a0053009ae86022fb329959b92eec28a1))
* **rfc8555:** ACME HTTP-01 key authorization and challenge responder primitives ([c1e2efb](https://github.com/Lemon4ksan/goose-wing/commit/c1e2efb2e0c7dbe8a15de3d8c3409df92820376b))
* **rfc9440:** Client-Cert/Client-Cert-Chain codec and proxy sanitization ([7919ffe](https://github.com/Lemon4ksan/goose-wing/commit/7919ffeb9adef70fa372ac976c900b5aa6a49929))
* **rfc9458:** binary HTTP codec and Oblivious HTTP seal/open over HPKE ([ad89c57](https://github.com/Lemon4ksan/goose-wing/commit/ad89c57f2178c92709e2f936439d5d4638240680))
* **rfc9875:** HTTP Cache Groups parse/serialize and group invalidation ([1780a09](https://github.com/Lemon4ksan/goose-wing/commit/1780a0955a5a8382f0889995100ef19c39ae558b))
* **router:** implement Flat Register Routing with L0 SWAR/SIMD register table ([d7713ff](https://github.com/Lemon4ksan/goose-wing/commit/d7713ff7a31cb96337a4325e1b0eb7ba3d897077))
* **security,perf,tests:** harden TLS/crypto/protocol stack, optimize reactor/router hot paths, and expand conformance suites ([40a3c4e](https://github.com/Lemon4ksan/goose-wing/commit/40a3c4eb6ae36b67286154fad3d23b502c42bcba))
* **security:** add O(1) arena-backed EdgeRateLimiter for 4096+ client IPs ([9f1bd51](https://github.com/Lemon4ksan/goose-wing/commit/9f1bd517dc778dd37833bbf8910873f6e4ad4b57))
* **server,docs:** pass h2spec 145/145, add QPACK oracle and reports ([63b3fca](https://github.com/Lemon4ksan/goose-wing/commit/63b3fcac8c2eb21eb9331c3865210ce2b8a07fc7))
* **server:** achieve full protocol and RFC parity with uWebSockets ([ad830ff](https://github.com/Lemon4ksan/goose-wing/commit/ad830ff0d4560b419eb5bcefd6231fdd7cbc8a7c))
* **server:** add NGINX reverse-proxy harmony for client IP, connection closing, and SSE buffering ([7630edf](https://github.com/Lemon4ksan/goose-wing/commit/7630edf2c71781299b6c18059fdb5db7cd054a04))
* **server:** drive serve_reactor and serve_reactor_tls via io_uring, RIO, kqueue, and kTLS ([a24c3a7](https://github.com/Lemon4ksan/goose-wing/commit/a24c3a77c9c4eab79e77e9b018f77e7cd18901c9))
* **server:** expose mTLS, ALPN, keylog, timeout, DoS limit, header, and socket controls ([8c6bfca](https://github.com/Lemon4ksan/goose-wing/commit/8c6bfca4c65105b4e295a421ea16309649089be1))
* **server:** HTTP/2 Stream Spill Slab Pool for zero-alloc continuation arena ([820a83a](https://github.com/Lemon4ksan/goose-wing/commit/820a83a78b91838f558ee313cf87bfe893f04f9a))
* **server:** integrate HttpServer and serve_reactor into benchmark suite ([7df2c35](https://github.com/Lemon4ksan/goose-wing/commit/7df2c35030094c978c6ab6ddcf2ff481c9c63e73))
* **server:** support RFC 7239 Forwarded header in client IP extraction ([23b1f74](https://github.com/Lemon4ksan/goose-wing/commit/23b1f74889ae85409cfc027342ead646dde7fbd3))
* **server:** zero-allocation HTTP/1.1 reactor, pre-baked static fast path, and EGM security hardening ([cdbbfcf](https://github.com/Lemon4ksan/goose-wing/commit/cdbbfcf1ea36fa17017ee6c41f165c36fe7e8d05))
* **test:** implement LLVM-grade testing overhaul, ratchet baseline, and ([b70126f](https://github.com/Lemon4ksan/goose-wing/commit/b70126f402d9e5670edf957628a615448b474663))
* **test:** migrate repl suites and risk gating to native goose-lit ([e027eb6](https://github.com/Lemon4ksan/goose-wing/commit/e027eb6de8f3d7690e52cc2d89f8888fc381d076))
* **tls,auth:** add PKCS[#10](https://github.com/Lemon4ksan/goose-wing/issues/10) P-256 CSR builder and RFC 8555 ACME wire/JWS codecs ([1843349](https://github.com/Lemon4ksan/goose-wing/commit/18433496c5c004c506feb231426a50cf641895a3))
* **tls,client,docs:** make OS system root CA loading optional via use_system_roots (default true) ([211db24](https://github.com/Lemon4ksan/goose-wing/commit/211db24fc268b6b752589c51005d69c7873a0c79))
* **tls,client,server:** wire pluggable TLS backend across Transport, Session, and HttpServer ([7f3f025](https://github.com/Lemon4ksan/goose-wing/commit/7f3f0256712d41dd37f55f01e74f4347b18b9d82))
* **tls,client:** add expired_leaf_grace_sec and strict ALPN mismatch handling ([534f511](https://github.com/Lemon4ksan/goose-wing/commit/534f51184b474df26b67a853925cb2ee67f60a81))
* **tls,crypto:** implement Wave 1 vendor audit features and optimizations ([d4d0378](https://github.com/Lemon4ksan/goose-wing/commit/d4d037869b3b4f8e5ab53ae59e227fc49428c807))
* **tls,docs:** harden optional OpenSSL C shim and document audited TLS backend choice ([bca0ef0](https://github.com/Lemon4ksan/goose-wing/commit/bca0ef077b41655f13c321579964cdc4bfb0cecd))
* **tls,net:** add bidirectional mTLS, non-blocking TlsStream, POSIX poll, pre-connect TCP options, and OS root CA lookup ([752eedd](https://github.com/Lemon4ksan/goose-wing/commit/752eedde88d5db3c530e7420ca61aa9058d28ea7))
* **tls,server:** add arena SniRegistry and pre-handshake SNI in TlsEndpoint ([5678314](https://github.com/Lemon4ksan/goose-wing/commit/5678314d2ed00b3de16594f0e3621836f06aba38))
* **tls,shim:** expose session ticket, OCSP requirement, PQ hybrid, CRL, timeout, and keylog controls ([0a6e909](https://github.com/Lemon4ksan/goose-wing/commit/0a6e90901e2a1f1232ea40acf1e652427eecad04))
* **tls:** add fullchain certs, RSA PEM keys, P-256 key_share, and HRR in PureGoose ([3c71e19](https://github.com/Lemon4ksan/goose-wing/commit/3c71e19314cb81ee0e87f277f014c62a4292970a))
* **tls:** add kTLS cmsg record shims and in-memory cipher slot seal/unseal ([c73b4b5](https://github.com/Lemon4ksan/goose-wing/commit/c73b4b50b7ef4325624a7dac9850212c8bc87dff))
* **tls:** add opt-in TlsMinVersion.Tls12 fallback across OpenSSL, Schannel, and macOS SecureTransport ([03cd61c](https://github.com/Lemon4ksan/goose-wing/commit/03cd61ce6967986ae1fa38c67ff779564d2e850e))
* **tls:** add RFC 7468 PEM decoder, PKCS[#8](https://github.com/Lemon4ksan/goose-wing/issues/8) / SEC 1 key parsers, and ([9018df7](https://github.com/Lemon4ksan/goose-wing/commit/9018df753b1324a936d1ef36cd414a6066e793be))
* **tls:** add RFC 9001 TLS 1.3-over-QUIC CRYPTO handshake with SNI and 0x0039 ([d1f1532](https://github.com/Lemon4ksan/goose-wing/commit/d1f1532030537e94e4200a43440c8b002c97238c))
* **tls:** implement TLS 1.3 mutual authentication (mTLS) client verification and codec ([fff3b49](https://github.com/Lemon4ksan/goose-wing/commit/fff3b4946f31f2e42bfb2277e21799d02d8432d9))
* **tls:** wire live TLS 1.3 transport, session tickets, and enforce RFC 6797 HSTS ([8707e81](https://github.com/Lemon4ksan/goose-wing/commit/8707e81763e185e22c47d23ee678b222458d8723))
* **tooling:** migrate scripts to python 3 standard library and consolidate recipes in Justfile ([5c5e643](https://github.com/Lemon4ksan/goose-wing/commit/5c5e643e56e6947ee01faf18d464fc77dc677066))
* **tools:** add automated C header generator and CI drift checker ([dd78072](https://github.com/Lemon4ksan/goose-wing/commit/dd78072a7c1ceb7277cf17c390ab70e45df07eea))
* **tools:** add BoGo shim, TLS audit suites (tlsfuzzer/TLS-Anvil/TLS-Attacker/testssl), and expand badssl ([defc4db](https://github.com/Lemon4ksan/goose-wing/commit/defc4dbf85019add20d9072e88fffba286ae7b8e))
* **tools:** add H2EdgeSession h2spec, H3EdgeSession QUIC interop, and CT harnesses ([ab43a45](https://github.com/Lemon4ksan/goose-wing/commit/ab43a45414eed532600868c67ff43e4467a03a1a))
* **tools:** add HTTP Garden adapter, HPACK/QPACK vectors, h3spec, quic-interop-runner, and netem/packetdrill ([57fbd3f](https://github.com/Lemon4ksan/goose-wing/commit/57fbd3f763cfd461202fe765ce49082abd83417a))
* **tools:** add Wycheproof/CCTV/ACVP vector suite, dudect timing harness, and ctgrind/TIMECOP ([bc762ea](https://github.com/Lemon4ksan/goose-wing/commit/bc762ea7b9bfd18524cd1dcc4dd8d12b6240360d))
* **tools:** add x509-limbo/BetterTLS/PKITS and JA4DB/WPT conformance testbeds ([86d8c25](https://github.com/Lemon4ksan/goose-wing/commit/86d8c2591262007dd23d2fc7755ee07898e3b49e))
* **tools:** expand tls/http3/h2spec suites and add smuggling, cache, and badssl testbeds ([86c6df2](https://github.com/Lemon4ksan/goose-wing/commit/86c6df244d371a5ef938de9c879efe2a43cbe2a9))
* **websocket:** implement RFC 8441 and RFC 9220 Extended CONNECT over H2 and H3 ([7ad520c](https://github.com/Lemon4ksan/goose-wing/commit/7ad520cd162b7f3c1b308f57310a758a5f853afd))
* **wire,client,server:** implement two-tier Vulkan-style wire and L7 ([fd98117](https://github.com/Lemon4ksan/goose-wing/commit/fd98117db3b82aaf1d9cf630f7d174c9ad3765b3))
* **wire:** add Pipeline State Objects (PSO) and Vulkan Synchronization2 fences/semaphores ([3460703](https://github.com/Lemon4ksan/goose-wing/commit/3460703411cba0d9f89cbf5ce0b5c4e65fc6df2d))
* **wire:** enforce command buffer lifecycle FSM, 16KB enterprise frame buffers, and 24-bit overflow guards ([f06830f](https://github.com/Lemon4ksan/goose-wing/commit/f06830fa81049a0d4f76ed4f8a8738fb9defe1db))
* **wire:** implement atomic queue_submit_batch with full-drain send, fence signaling, and driver dispatch ([0641f4c](https://github.com/Lemon4ksan/goose-wing/commit/0641f4c551fc7b553b844db58236ea60575407a8))
* **wire:** implement WireCommandPool explicit memory allocator and resource reset ([45a93d4](https://github.com/Lemon4ksan/goose-wing/commit/45a93d4aab3a8df1d1384b67f959ef23810923dd))
* **wire:** introduce typed WireResult enum and Vulkan device/queue object hierarchy ([01a9db6](https://github.com/Lemon4ksan/goose-wing/commit/01a9db60b12325485fee7874fbc4d5822f74e0cb))
* **wire:** introduce vulkan-style zero-allocation wire command buffer and framing api ([ccde78f](https://github.com/Lemon4ksan/goose-wing/commit/ccde78f2d0eb417adedb2c3a7941db666aba473a))
* **wire:** prove checkfree ingress parsers and static RAM budget ([8ff06ec](https://github.com/Lemon4ksan/goose-wing/commit/8ff06ecdd7437417b284216dfed67f5428962ae5))
* **ws,compress:** implement RFC 7692 permessage-deflate sliding window and pass 517/517 Autobahn ([fb196ab](https://github.com/Lemon4ksan/goose-wing/commit/fb196ab1abf148326c01f64df3b98d43b58971e7))
* **ws,http2:** implement RFC 8441 WebSockets over HTTP/2 extended CONNECT ([1321199](https://github.com/Lemon4ksan/goose-wing/commit/1321199fdca4079e214227797762c72f1e1ddb3e))


### Bug Fixes

* address Plan 1A final-review security, ABA, thread_fn, and framing findings ([689ad8b](https://github.com/Lemon4ksan/goose-wing/commit/689ad8be2a4fd68b78e406d7c82be25942889460))
* **auth,tls:** zeroize ephemeral handshake secrets and tighten JWK/DPoP/RSA checks ([2e3f586](https://github.com/Lemon4ksan/goose-wing/commit/2e3f5869fce9f6a22a5e6033354dde8ea7ea11b4))
* **auth:** enforce 2048-bit RSA minimum, 2048B JWT raw_payload, DPoP duplicate key checks, and add gen_rfc_specs.py ([1ddd767](https://github.com/Lemon4ksan/goose-wing/commit/1ddd76744c6b878006b90de59844d005f4142935))
* **auth:** enforce authz status, harden ACME URL validation, and remove bool-trap params ([a86c0d7](https://github.com/Lemon4ksan/goose-wing/commit/a86c0d77865353e2d2064ebcbdf53546aa5cc183))
* **auth:** enforce dpop jti presence, algorithm binding, and uri normalization invariants ([37bf822](https://github.com/Lemon4ksan/goose-wing/commit/37bf822e808e89bde0d5c70b2577e71ca8a180b2))
* **auth:** enforce RFC 7515, 7517, 7519, 7616, 7617, 7636, 7662, 8628, and 9449 wire invariants from goose2rfc audit ([7793d7b](https://github.com/Lemon4ksan/goose-wing/commit/7793d7bb4fc83786de8520a594ee8951fc36d982))
* **auth:** enforce RFC 7616/9449/7517 invariants and pre-commit static checks ([f88eea2](https://github.com/Lemon4ksan/goose-wing/commit/f88eea228880b20d59aa59fea397799cbbd14f43))
* **auth:** harden digest response validation, session algo checks, and ufcs try_set ([509792e](https://github.com/Lemon4ksan/goose-wing/commit/509792e7a7a063de997901ea4acdd161d5aad74b))
* **auth:** harden DPoP, PKCE, Digest SHA-512-256, JWT/JWE/JWK/JWKS, and OAuth ([97c35d1](https://github.com/Lemon4ksan/goose-wing/commit/97c35d17992fa641ab8a848ed45817c1d6340021))
* **auth:** harden RFC compliance, parser boundaries, and state synchronization across auth suite ([5005593](https://github.com/Lemon4ksan/goose-wing/commit/50055930da717b89b6a1c65a9c75e4d2b572ad9c))
* **auth:** prevent jwks key confusion and enforce curve and entropy boundaries ([e4f5c3f](https://github.com/Lemon4ksan/goose-wing/commit/e4f5c3f0013e3b3ff2bba57b58357ebce082e080))
* **bench:** handle peer disconnect in backpressure, prevent slot leak on overflow, and reject oversize fragments ([9f3b830](https://github.com/Lemon4ksan/goose-wing/commit/9f3b830a6583bdbd54192bae8bb074cdfa9c6e02))
* **build,cookie,tests:** sync core.build tls_backend shim, restore rvalue cookie delta args, and align RFC 5280 NameConstraints test ([2e23cf7](https://github.com/Lemon4ksan/goose-wing/commit/2e23cf797b47e8766e21e0231ac0e38f6b68c921))
* **cache:** resolve LRU corruption, 304 freshness desync, and single-flight race ([32f2e8e](https://github.com/Lemon4ksan/goose-wing/commit/32f2e8e4ebef61708e49cc48941e0d8a028aaa3f))
* **ci:** fix ARM64 simd warnings, Windows zip paths, OpenSSL 3.0 sig check, CLI LIT, and unbuffered logs ([a26357f](https://github.com/Lemon4ksan/goose-wing/commit/a26357f16c8cff6ac9a56593b501ba806a785e35))
* **ci:** resolve Windows weak-symbol JIT link, macOS Clang warnings, sancov shim, and POSIX/gRPC tests ([108f3ab](https://github.com/Lemon4ksan/goose-wing/commit/108f3ab1131f4bb7b21565988a9dd070ed7b3450))
* **client:** disable auto-redirects on ACME signed JWS POST requests ([ea5d99c](https://github.com/Lemon4ksan/goose-wing/commit/ea5d99cb6e4101649cdd21eadb926e0270b46f9f))
* **client:** enforce RFC 9110/9112/9842 trailer, chunked, dictionary origin, and rollback invariants ([dfba39b](https://github.com/Lemon4ksan/goose-wing/commit/dfba39b779606840db08fdce23e6fba6ea63447e))
* **client:** harden 6-phase pipeline, samesite isolation, hsts redirects, and ssrf guards ([239ccc0](https://github.com/Lemon4ksan/goose-wing/commit/239ccc0e1daac48528bbfc4a71a91473648a11ae))
* **client:** remediate audit defects and eliminate magic numbers across client package ([e5f752e](https://github.com/Lemon4ksan/goose-wing/commit/e5f752e3c7ad643297955273fe6868f051050f7e))
* **client:** remediate round 3 audit defects across protocol, state machine, and bounds ([a821b6f](https://github.com/Lemon4ksan/goose-wing/commit/a821b6fefe71ccf50e1d9299d715892728eeb1d0))
* **client:** resolve RFC/security audit findings and transactional rollback invariants ([00e586c](https://github.com/Lemon4ksan/goose-wing/commit/00e586c560f94aef327c7da25d325550dcdfba17))
* **compat:** ensure Goose v2026.4, ARM64 C shim, and CI compatibility ([c755f60](https://github.com/Lemon4ksan/goose-wing/commit/c755f6041d6abe4b177bf28d8fe760b9025e4767))
* **compress,quic:** fix zstd 4-stream chunk partition, quic vn bounds, and ack offset ([1afcfe6](https://github.com/Lemon4ksan/goose-wing/commit/1afcfe6b447812a72393fcc5a3ee4c57482a3645))
* **compress:** validate gzip reserved flags, zlib cinfo, stream finality, and ring buffer 0-byte bounds ([8ac67f1](https://github.com/Lemon4ksan/goose-wing/commit/8ac67f131a0ea57c01e661e0175d0b3574da5d68))
* **cookie,client,tests:** align cookie date DOM range, QUERY 0-RTT guard, and LIT test seams ([ef78f73](https://github.com/Lemon4ksan/goose-wing/commit/ef78f736bf074ee2048eb5610e8d0518ce2ef0c8))
* **cookie:** enforce RFC 6265 syntax, serialization, PSL rules, and transactional rollback ([d93fc4c](https://github.com/Lemon4ksan/goose-wing/commit/d93fc4c3a57f1c88fcb58ca902198debd8462245))
* **cookie:** prevent localhost cross-origin injection, wildcard psl bypass, and integer overflows ([966b5b1](https://github.com/Lemon4ksan/goose-wing/commit/966b5b1df1f73faa31cfcaaf117a80454375710d))
* **core,tests:** drop duplicate ::split_once UFCS shim and align LIT/test imports and RFC 5280 URI constraints ([d28e9f9](https://github.com/Lemon4ksan/goose-wing/commit/d28e9f93025883e101144d4513f9a74bcbf3d9c8))
* **core:** remediate 24 audit defects across crypto, compress, time, url, and io ([8df8275](https://github.com/Lemon4ksan/goose-wing/commit/8df827569d8f5da33eb62ee34817942b0095497e))
* **crypto,tls,quic:** resolve crypto audit defects (F001-F015) and harden protocol invariants ([39b296b](https://github.com/Lemon4ksan/goose-wing/commit/39b296b1bbc3816b849d1f14e69f639c291ee84d))
* **crypto,tls,security:** harden zeroization, debug narrowing casts, SSRF ranges, and SPIFFE verification ([1d38ed5](https://github.com/Lemon4ksan/goose-wing/commit/1d38ed5e8877e2169413207efce278d5daf99fac))
* **crypto,tls:** harden constant-time primitives, default TLS to Auto, and expand test coverage ([7427ff1](https://github.com/Lemon4ksan/goose-wing/commit/7427ff11157d519fbf821926b901dc72d32b1da5))
* **crypto:** add ct_declassify barriers and remove ctgrind verification bypasses ([417fab7](https://github.com/Lemon4ksan/goose-wing/commit/417fab7940e914c96dd23a4523c181da8ff2d06d))
* **crypto:** fix poly1305 2^128 block boundary padding truncation ([96e6691](https://github.com/Lemon4ksan/goose-wing/commit/96e6691f3853461bf357fb5a5ab8d217094fb50e))
* **crypto:** harden AES, ECDSA P-256/P-384, and RSA with constant-time primitives and blinding ([be71fbe](https://github.com/Lemon4ksan/goose-wing/commit/be71fbecab68bdc573a2fa05885f3cb3eae22d57))
* **crypto:** harden core primitives, C shims, ML-KEM-768, and CT tooling ([de45227](https://github.com/Lemon4ksan/goose-wing/commit/de45227997b0fc7752d3fe0c33f71fc89295b811))
* **crypto:** replace secret-dependent branching with branchless fe_cswap in x25519 montgomery ladder ([bc89750](https://github.com/Lemon4ksan/goose-wing/commit/bc897502229b66452041f0280f72606f5a878319))
* **driver:** enforce memory partition bounds, eliminate io_uring leak, and protect arena reads ([0233334](https://github.com/Lemon4ksan/goose-wing/commit/02333341c617b8765de020ec9fbcb7d694e93027))
* **examples:** resolve review findings in google_oauth_drive ([1f119a1](https://github.com/Lemon4ksan/goose-wing/commit/1f119a10ad2dab887c5c9c0a8470fe072d2205d1))
* **fingerprint:** align JA4/JA4H, Akamai, and p0f with specifications and harden bounds ([18e7a93](https://github.com/Lemon4ksan/goose-wing/commit/18e7a9385c687fe478277623ca5fc8aadeb9beba))
* **fuzz:** pre-fault 16 KB target working set before sweep RSS baseline in complexity gate ([110e89b](https://github.com/Lemon4ksan/goose-wing/commit/110e89bec2090a725e2007b818f80b796d2f3579))
* **fuzz:** use Win32 OpenProcess for PID check and valid CREATE_NO_WINDOW daemon flags ([5209afd](https://github.com/Lemon4ksan/goose-wing/commit/5209afd3d12523e19bc485ca1105d35e53ef6e3b))
* **gate:** use portable relative paths in gcrap baseline and resolve goose-lit from PATH ([ded54ba](https://github.com/Lemon4ksan/goose-wing/commit/ded54ba710fc5f93dc664c9ea26f3c3295b245c8))
* **grpc,http3,docs:** enforce transactional out-buffer hygiene and align ([697713c](https://github.com/Lemon4ksan/goose-wing/commit/697713c3d932bb79a7b65e7ec4f1ac23671867ce))
* **grpc:** harden framing, trailer status extraction, and deadline overflow ([6604574](https://github.com/Lemon4ksan/goose-wing/commit/6604574b3e70df46b5ab6687efbc66d1a0ebd7da))
* **h2,http:** fix padded data content-length, rst isolation, and chunk ext escaping ([ae505ad](https://github.com/Lemon4ksan/goose-wing/commit/ae505ad324bef1cd2d92e5d99fd17ba2bbafc507))
* harden protocol, TLS, cookie, gRPC, and IO parsers with hostile test suites ([2f190d4](https://github.com/Lemon4ksan/goose-wing/commit/2f190d4ea003b0a7f284bfb17e486910faa9775d))
* harden TLS CSPRNG/ML-KEM, unify HTTP SFV/DCB, fix server timers, and expand WirePipeline to 64 slots ([477461e](https://github.com/Lemon4ksan/goose-wing/commit/477461e84cfc4f3c76487dc826da52b451861949))
* **http,http2,http3:** fix spill compaction, zeroization, sensitivity, and poll peek ([a7ff453](https://github.com/Lemon4ksan/goose-wing/commit/a7ff453be84dc36e938bae449af59ab0a7062819))
* **http,rfc:** resolve HTTP audit defects (F009-F015) and modularize RFC constants ([00260aa](https://github.com/Lemon4ksan/goose-wing/commit/00260aa8386252903dd3cd77dfc857ce43d3124b))
* **http2,http3:** close remaining header scratch zeroization gaps ([ae10147](https://github.com/Lemon4ksan/goose-wing/commit/ae10147148d6a82e089b8efc77061d2c12a340d5))
* **http2,quic,http3:** enforce edge session, ACK, padding, AA PTO, and HPACK invariants ([bc650f0](https://github.com/Lemon4ksan/goose-wing/commit/bc650f075a81bdb6ba837c34639c3151f16408cf))
* **http2,tls:** fix H2 recv window leak, control ACK tracking, REFUSED_STREAM HPACK sync, and empty-ALPN RequireMatch ([837d30d](https://github.com/Lemon4ksan/goose-wing/commit/837d30dd82927005d24e41b1835bfa077fcb6c17))
* **http2,tools:** preserve raw HPACK octets when HTTP/2 rules disabled and auto-drain QPACK blocked streams ([bf9fb1e](https://github.com/Lemon4ksan/goose-wing/commit/bf9fb1ee624624b9fbcc9b5ab450a5f434eb8906))
* **http2:** account for connection flow control on reset streams per rfc 9113 ([64d3f01](https://github.com/Lemon4ksan/goose-wing/commit/64d3f01b4e766603fd79dab8856ddf0cd718d389))
* **http2:** enforce H2EdgeSession RFC 9113/9218 conformance and headers self-dep RST_STREAM ([9bea67a](https://github.com/Lemon4ksan/goose-wing/commit/9bea67a2224d0f764cca0cb95e983858d095aebb))
* **http2:** enforce RFC 9113/9218/7838 stream states, pseudo-header syntax, TE, and rollback invariants ([d5a135d](https://github.com/Lemon4ksan/goose-wing/commit/d5a135da80469589a00ea3d126d321acdb389099))
* **http2:** harden control flood, stream reclamation, frame bounds, and HPACK validation ([9b9630f](https://github.com/Lemon4ksan/goose-wing/commit/9b9630f4ca7984e430021d39e88b956b767af40e))
* **http2:** preserve END_STREAM on full wire_out and reclaim polled event data chunks ([13612d0](https://github.com/Lemon4ksan/goose-wing/commit/13612d0e60b3086e0c0fc723284f70a89b1ac2a9))
* **http3:** enforce qpack zero ric base invariants and max table capacity bounds ([1629f36](https://github.com/Lemon4ksan/goose-wing/commit/1629f3637850dc6afb1a603c187c435c733ed9ff))
* **http3:** harden QPACK insert limits, RIC validation, and H3 stream ([f1fa420](https://github.com/Lemon4ksan/goose-wing/commit/f1fa420ebf4a4c19a0b495c89569937ef1e0e8ea))
* **http3:** reject &gt;1024 concurrent ignored uni streams with ([758ee79](https://github.com/Lemon4ksan/goose-wing/commit/758ee79f80daaa84a8d234896996d67af1a9b08e))
* **http3:** resolve H3EdgeSession reset, blocked QPACK &gt;4KiB, trailer, and header review findings ([53e18b4](https://github.com/Lemon4ksan/goose-wing/commit/53e18b435caaf2d34ed10b62eb79325d53fdaef8))
* **http:** enforce RFC 9110, 9112, 9421, 9457, 9651, 7239, and 6797 wire invariants from goose2rfc audit ([d5c56c6](https://github.com/Lemon4ksan/goose-wing/commit/d5c56c6d45072e1afdddffe7522e354cca4c4f66))
* **http:** harden chunked FSM extension validation, bare LF detection, ([c425691](https://github.com/Lemon4ksan/goose-wing/commit/c42569157aab596274ebd7b074f68af8bdf3ad74))
* **http:** resolve bounds, silent drops, and RFC compliance defects ([9b9e555](https://github.com/Lemon4ksan/goose-wing/commit/9b9e555e1c47ed6473d586732342f6d77e2cc5b4))
* **http:** resolve h2spec flow-control/continuation and client H1/H2 seam bugs ([24b052f](https://github.com/Lemon4ksan/goose-wing/commit/24b052fd11a761781d61cc3b328800e2a7baf618))
* **http:** validate cr byte on split crlf chunk terminators per rfc 9112 ([74025d3](https://github.com/Lemon4ksan/goose-wing/commit/74025d386f1f8e73aa4a3d0d2b989573c6aae9df))
* **io:** enforce pipe completion lifecycle, slice io 0-byte bounds, and zstream trailing finality ([3288a8b](https://github.com/Lemon4ksan/goose-wing/commit/3288a8b3209d3ab61b8c5fda96ee23a4283199d8))
* **io:** handle limit reader eof, 0-byte reads, and negative limit boundaries ([387b8c4](https://github.com/Lemon4ksan/goose-wing/commit/387b8c4d927aacfda535337e2a3226e512c84221))
* **io:** resolve ring buffer wraparound fragmentation and add zero-copy ([bf1c562](https://github.com/Lemon4ksan/goose-wing/commit/bf1c562ae6e03936f43713e6672bce51dc5f0efe))
* **jwt:** harden RFC 7515/7519/8725 invariants and type isolation ([e8c8643](https://github.com/Lemon4ksan/goose-wing/commit/e8c8643150de11ba0ef2d75a279ef2297f7be9e1))
* **math:** guard u64_max boundary in jitter backoff preventing entropy collapse ([e095f96](https://github.com/Lemon4ksan/goose-wing/commit/e095f96963e2869aa5b635e2ac6e0b8058e7ede1))
* **net,realtime,security:** harden protocol parsers, bounds, and lifecycle invariants ([09e6fc4](https://github.com/Lemon4ksan/goose-wing/commit/09e6fc4645a079fb1ea79208918007d96bce4bdd))
* **net,server:** scale kqueue/uring timeouts to ns, await RIO AcceptEx cancel, and close kTLS on KeyUpdate ([6bb9476](https://github.com/Lemon4ksan/goose-wing/commit/6bb94768b52d1a568944443fbaa7d0944bc078d0))
* **net:** check native_uring_probe() == 0 in uring_is_available ([98131d6](https://github.com/Lemon4ksan/goose-wing/commit/98131d639bf3d184e5cc75d0c092522c450aa9ab))
* **net:** detect unbound AF_INET6 UDP sockets in wing_udp_sendto_dual ([359fea8](https://github.com/Lemon4ksan/goose-wing/commit/359fea8673c5c75d1dac3e064b90d3a3c65fa099))
* **net:** enforce RFC 9484, 9298, 9460, and 9112/9113 wire invariants from goose2rfc audit ([a11ad51](https://github.com/Lemon4ksan/goose-wing/commit/a11ad51e5b484b476d63aba796f85e96130d5e41))
* **net:** reclaim closed and evicted connection pool slots preventing starvation ([df7ac74](https://github.com/Lemon4ksan/goose-wing/commit/df7ac741f7640b1ba07fc6d24dceaf27f5f3017b))
* **net:** resolve coarse timer skips, backpressure loss, and proxy v2 tlv serialization ([03a897c](https://github.com/Lemon4ksan/goose-wing/commit/03a897c01190a1aa3e607fc0abb0a84c13e9b3ed))
* **net:** resolve half-closed socket descriptor leak and graceful drain deadlock ([b2b1c48](https://github.com/Lemon4ksan/goose-wing/commit/b2b1c4893042c7edfa32beaa7a444c6364676e68))
* **pipeline:** harden server CORS/JWT/claims, client clock/TLS/WS/Digest, and CSPRNG fail-closed ([8766f76](https://github.com/Lemon4ksan/goose-wing/commit/8766f76683d1637a23c517a361fb888e13e0b220))
* **protocol:** enforce transactional rollback and two-phase commits in QUIC and HPACK ([ec894ac](https://github.com/Lemon4ksan/goose-wing/commit/ec894acab94cd3bcf424c36f1874ef6a25b5668c))
* **protocol:** remediate edge regressions in chunked, altsvc, qpack, and test suites ([e80f1b1](https://github.com/Lemon4ksan/goose-wing/commit/e80f1b1eb842e727dff8ad28094e352da807657e))
* **protocol:** remediate rfc compliance defects across transport, framing, codecs and semantics ([3d48495](https://github.com/Lemon4ksan/goose-wing/commit/3d48495f10c3bf3227d0957580f7acb73ec0b915))
* **protocol:** resolve RFC 9000/9112 edge bugs, flow-control overflows, and smuggling desync ([e0c84e4](https://github.com/Lemon4ksan/goose-wing/commit/e0c84e447b53b7e10903f10d34af41040eb21541))
* **protocol:** resolve RFC 9113, RFC 9114, RFC 9204, RFC 6455, and RFC 6265bis edge bugs and spec invariants ([20c5d5b](https://github.com/Lemon4ksan/goose-wing/commit/20c5d5b59036fb157c57e2ad036c7c63a691c26e))
* **proxy,http3,docs:** fix H2 request header filter and sync RFC/README types ([8d469eb](https://github.com/Lemon4ksan/goose-wing/commit/8d469eb81f2c312a7fead39e25de536539a0d419))
* **proxy:** address HTTP/2 upstream review findings ([07f67e9](https://github.com/Lemon4ksan/goose-wing/commit/07f67e9829a033fe3eeb534fd5b7826d5cefc8f2))
* **proxy:** enforce cumulative probe deadline and guard unregister slot mutation ([b1ef264](https://github.com/Lemon4ksan/goose-wing/commit/b1ef2647ca7100146b44d6cfdb5bae3e7254954c))
* **proxy:** isolate shared-SNI TLS pool keys, preserve compound TE, and harden 101 framing ([7eff84a](https://github.com/Lemon4ksan/goose-wing/commit/7eff84a51527624a84101326de6c592840604562))
* **proxy:** preserve circuit_open when draining targets complete requests or probes ([0f8bd36](https://github.com/Lemon4ksan/goose-wing/commit/0f8bd36f6e8083e27ca8392c769d4606b133d347))
* **proxy:** resolve p2c degradation loss, xff perimeter spoofing, probing hysteresis, and limiter sync ([1fda951](https://github.com/Lemon4ksan/goose-wing/commit/1fda95190c372a2f0480acbd884a84a5f2ee12bd))
* **quic,http3:** reclaim closed streams, handle STOP_SENDING, and fix H3 edge checks ([0a1b788](https://github.com/Lemon4ksan/goose-wing/commit/0a1b78861ed0c17a65c2dbb49b055bcc31a5e298))
* **quic:** address Task 15 server endpoint review findings ([a1c0b74](https://github.com/Lemon4ksan/goose-wing/commit/a1c0b741d007194f29e5161a740ba0195e21fb34))
* **quic:** emit RFC 9000 Version Negotiation for 0..255B CIDs in QuicServerEndpoint ([0edc29b](https://github.com/Lemon4ksan/goose-wing/commit/0edc29b50529479db46c22e8d142595fc01f0373))
* **quic:** resolve cross-module frame mapping, stream limits, and congestion bugs ([190ae19](https://github.com/Lemon4ksan/goose-wing/commit/190ae198609cbe699aaedd5a67757851c2e992a8))
* **quic:** resolve RFC 9000/9001/9287 security, header protection, and ([5afa1d6](https://github.com/Lemon4ksan/goose-wing/commit/5afa1d65d01248fedea7f9417bb99f1bf4acf758))
* **quic:** verify Retry tags, isolate 0-RTT keys, add KeyUpdate, and enforce AEAD limits ([259a5b0](https://github.com/Lemon4ksan/goose-wing/commit/259a5b0494d48043a1354b4e800505a4b1048cbf))
* **realtime,tools:** fix WebSocket tcp_recv max_len/timeout arg order, send FIN on close, align Autobahn table ([1730029](https://github.com/Lemon4ksan/goose-wing/commit/1730029f68f4fe7cc0e4ae178ad2363280ca1672))
* **realtime:** resolve backpressure phantom bytes, topic palette reset, and buffer truncations ([520a5c7](https://github.com/Lemon4ksan/goose-wing/commit/520a5c7288319ceb43f9003419d4efc311c9e963))
* remediate audit defects across 10 network stack packages and update specifications ([2d5cba4](https://github.com/Lemon4ksan/goose-wing/commit/2d5cba4f7aedd4fbb5e2d0f9ad1d6a50832d89b1))
* resolve 24 end-user, protocol, and crypto audit-swarm bugs with LIT regression suites ([126c1e1](https://github.com/Lemon4ksan/goose-wing/commit/126c1e1edd67ce7c56a123160b498155b4dcbb6e))
* resolve cross-component RFC edge-case bugs and expand OSS-Fuzz oracles ([d9ebf37](https://github.com/Lemon4ksan/goose-wing/commit/d9ebf372cd2557359d97775c5aa16121d8a5f1d7))
* resolve protocol seam bugs and expand live client E2E suites ([2772506](https://github.com/Lemon4ksan/goose-wing/commit/2772506ece83b26abebca4eefef874d3657ef061))
* resolve RFC compliance, state machine, and bounds bugs across tls, http2, http3, auth, and security ([0530c55](https://github.com/Lemon4ksan/goose-wing/commit/0530c556fe95b0b937aed080e96eb77bdfa90354))
* resolve RFC protocol conformance violations and edge-case framing bugs ([4065d69](https://github.com/Lemon4ksan/goose-wing/commit/4065d69553bb6bd1b8fcde7300c3c80194023ca2))
* resolve security, bounds, and protocol audit defects across ([5e30518](https://github.com/Lemon4ksan/goose-wing/commit/5e3051872e305ae92e636170fc20a648350b47b9))
* **rfc,core,http,tls,auth:** resolve RFC audit findings, update specs and shutdown handling ([36e5f51](https://github.com/Lemon4ksan/goose-wing/commit/36e5f519ce676d594892ff80ecc41c8a7242e6f0))
* **rfc9440:** wrap 122-col test lines and clamp injected client_cert_der_len ([d34fe7c](https://github.com/Lemon4ksan/goose-wing/commit/d34fe7cfc57465f5bd342ac0ff51b50201f58dd4))
* **rfc9875:** raise cache group budget to RFC-mandated 32 members ([bfde928](https://github.com/Lemon4ksan/goose-wing/commit/bfde9281aaac4e8812c2c9acb8848610c7b83b0d))
* **scripts:** support numeric section title prefixes in RFC citation auditor ([1ad6962](https://github.com/Lemon4ksan/goose-wing/commit/1ad6962b15ef256f3b0e0ed65cafdf5d49c78889))
* **sec:** address Phase 16 RFC invariants, smuggling defenses and URI constraints ([eb9397a](https://github.com/Lemon4ksan/goose-wing/commit/eb9397a773d0b802d9adb367afe62a1e8a338bfc))
* **sec:** enforce chunked FSM extension and trailer bounds, TLS 1.3 cookie/CA vectors, and cookie import limits ([99aaa03](https://github.com/Lemon4ksan/goose-wing/commit/99aaa03f356f3ce55c009d8c69076d595e66ceab))
* **sec:** enforce HTTP/3 trailer sequencing, flood defense, and X.509 pathLen constraints ([7a90fd1](https://github.com/Lemon4ksan/goose-wing/commit/7a90fd195a8ffcfbc76e143f50a111856527bd9c))
* **sec:** harden HTTP/3 bodyless & trailers, HTTP/2 :status validation, and X.509 DNS constraints ([e51ceb7](https://github.com/Lemon4ksan/goose-wing/commit/e51ceb7649c12abf2e479ba8e43b1e5a8e423edb))
* **security,protocol,shim:** remediate Wave 2 audit findings and expand conformance suites ([0276af9](https://github.com/Lemon4ksan/goose-wing/commit/0276af9a13b3f19530d5255598fbf1ba607c8465))
* **security,protocol,shim:** remediate Wave 3 audit findings and harden transport stack ([e822943](https://github.com/Lemon4ksan/goose-wing/commit/e8229432a66dfe582366eb432d3fbd44bec75a04))
* **security:** enforce RFC 9577, 9110, 8941, and 6454 wire invariants from goose2rfc audit ([5361141](https://github.com/Lemon4ksan/goose-wing/commit/5361141278cd2f768f84024e1bf0641a46cb3aaf))
* **security:** harden HPKE roles, CryptoJar, CSRF, Privacy Pass, SSRF, GCRA, and RFC 9421/9530 ([f7b1c2a](https://github.com/Lemon4ksan/goose-wing/commit/f7b1c2a543d89a6e29fda3fe085e8ebed02f5217))
* **security:** reject conflicting CL and TE framing headers in reverse proxy (RFC 9112) ([dd9a277](https://github.com/Lemon4ksan/goose-wing/commit/dd9a27796d9404c7d75602c3b62a82f3f8cf444c))
* **security:** resolve perimeter bypasses, cache poisoning, and cookie lifecycle hazards ([748fc5f](https://github.com/Lemon4ksan/goose-wing/commit/748fc5f180420def2e9be1272f745ad1f0f5ad4f))
* **server,client,cli,wire:** resolve protocol audit bugs and add regression suites ([222b59e](https://github.com/Lemon4ksan/goose-wing/commit/222b59eff7983b3ae35f0b59a709e3a830708997))
* **server,http3,auth:** resolve server audit defects and protocol edge cases ([336b23a](https://github.com/Lemon4ksan/goose-wing/commit/336b23a32e1ec7d6bb920d41ec3cc6dfe14e7c45))
* **server:** add generation ABA guard on SniRegistry and omit default compressed cert on SNI ([a05dac7](https://github.com/Lemon4ksan/goose-wing/commit/a05dac7750f2bfc2ddfb48b37326a68a839bdec2))
* **server:** enforce RFC 9110/9112/9113/6066 GOAWAY, Host port, SNI, H1.0 TE, and rollback invariants ([d6053af](https://github.com/Lemon4ksan/goose-wing/commit/d6053af4de29f5b14e17263d77ddf66d1118b241))
* **server:** fix reactor hang on Windows WSAPoll, sync headers, and route canonicalization ([b89f34e](https://github.com/Lemon4ksan/goose-wing/commit/b89f34e552d8dd2c79d6c739c8c05c72f62d0c2b))
* **server:** reclaim active reactor client connection slots upon loop exit ([a3fcc29](https://github.com/Lemon4ksan/goose-wing/commit/a3fcc29d2f56e6d03d3edc98be10d3491ae6dee8))
* **server:** resolve h2 bloom filter, route canonicalization, and pipeline sync bugs ([455c67b](https://github.com/Lemon4ksan/goose-wing/commit/455c67b4f7a402ec2cdccc5bc80a596c167644d1))
* **server:** resolve server audit defects (F001-F055) and add regression suite ([c2bcf64](https://github.com/Lemon4ksan/goose-wing/commit/c2bcf64177a504a674c747b81b849972c75c952c))
* **tls,bench:** verify wire-omitted root trust anchors and clear benchmark G-CRAP gate ([0134dfb](https://github.com/Lemon4ksan/goose-wing/commit/0134dfb3df69065b39fd0a5e01f0c45030895cd6))
* **tls,client,ci:** wire Linux kTLS TX/RX, preserve body_prechunked, raise 1B-frag TLS recv loop, and fix H3/Toxiproxy/LIT suites ([dd6916d](https://github.com/Lemon4ksan/goose-wing/commit/dd6916d110740a71f49cd0709de5c7d5bb72f0ea))
* **tls,crypto,bogo:** add P-256/P-384 ECDHE, deferred KeyUpdate, NST tls_flags, 64KB certs, and BoGo strict fixes ([a3a2c36](https://github.com/Lemon4ksan/goose-wing/commit/a3a2c3682a0483a4a0faa94b748f368e64626cf9))
* **tls,net:** harden endpoint alerts, edge runner timeout, and UDP dual-stack ([439d236](https://github.com/Lemon4ksan/goose-wing/commit/439d23684516145ffdf022507b653a96ec8faab0))
* **tls,shim:** scale handle tables to 4096, harden refcounted lifecycle, and load Windows ROOT CAs for OpenSSL ([db321b1](https://github.com/Lemon4ksan/goose-wing/commit/db321b1dddb7712be323e7bcfeb1f47238ae9f85))
* **tls,tools:** fix TLS 1.3 HRR transcript/version, 16385B inner limit, fatal alerts, BoGo shim, and Autobahn UNIMPL table ([af697f8](https://github.com/Lemon4ksan/goose-wing/commit/af697f86d5be261a7467f89866db859ffba79b64))
* **tls,tools:** stream large CRLs without 64KB/1024-entry cap, reject duplicate serials, wire max_chain_depth ([e5d7d1c](https://github.com/Lemon4ksan/goose-wing/commit/e5d7d1cf635cbfed710359710399e498e159f304))
* **tls:** add state locks, fail-closed CSPRNG, and RFC 8446 §5.5 AEAD record limits ([5b5e447](https://github.com/Lemon4ksan/goose-wing/commit/5b5e44731d0d2a8641167faf04242ffeaa1f9218))
* **tls:** clamp negative renew_before_sec and guard validity_not_after in cert_expires_within_sec ([f3824be](https://github.com/Lemon4ksan/goose-wing/commit/f3824be4458437fa5a41b543044bf635387a36bf))
* **tls:** eliminate secret-byte zero branch via shl_sat_u64 in ML-KEM-768 keccak_xor_bytes ([3d3fbca](https://github.com/Lemon4ksan/goose-wing/commit/3d3fbca524d29d45347807833a7c964003a52329))
* **tls:** enforce &gt;=2048-bit RSA in direct verify_certificate_verify_sig and align slot/CRL tests ([fe7d54c](https://github.com/Lemon4ksan/goose-wing/commit/fe7d54cf817718c9d6868314f2c3348801a71d83))
* **tls:** enforce newsessionticket extension limits and prevent ticket confusion ([2551969](https://github.com/Lemon4ksan/goose-wing/commit/25519691371d6a32b9934f60dc09429cb5c5b876))
* **tls:** enforce RFC 8446, 5280, 6962, and 9849 wire invariants from goose2rfc audit ([90b6132](https://github.com/Lemon4ksan/goose-wing/commit/90b6132153507ba975e59b7b134d683c1cf8ff87))
* **tls:** fix live TLS 1.3 OCSP, EncryptedExtensions supported_groups, and legacy zero serial interop ([424b349](https://github.com/Lemon4ksan/goose-wing/commit/424b34981aa97b8eb23b9719a2de38f8a563eec6))
* **tls:** guard tls_buf helpers to Windows/macOS to eliminate Linux -Werror=unused-function ([4cb79ab](https://github.com/Lemon4ksan/goose-wing/commit/4cb79ab4be18c09dd9890528a8c2a8841fddbb11))
* **tls:** harden ML-KEM-768 constant-time arithmetic and X.509/PKI verification ([3e10803](https://github.com/Lemon4ksan/goose-wing/commit/3e1080372657ff0e725bdefc739f4840298c1e9b))
* **tls:** harden PureGoose mTLS, ticket isolation, ECH, HRR, and KeyUpdate ([cbfe6dc](https://github.com/Lemon4ksan/goose-wing/commit/cbfe6dc348640c3645d1d46431023b3ba834155c))
* **tls:** harden X.509 chain, NameConstraints, OCSP, CRL, SCT, and PEM parsing ([13a462b](https://github.com/Lemon4ksan/goose-wing/commit/13a462b837c736115d7c7c16332329a88e18fe36))
* **tls:** make ML-KEM-768 keccak_xor_bytes branchless via mul_sat_u64 ([346be0d](https://github.com/Lemon4ksan/goose-wing/commit/346be0d76ec9ed0a0b67679c80755766ac5fba5d))
* **tls:** preserve RFC 6874 IPv6 zone stripping with canonical IPv6 parsing ([90fc3a1](https://github.com/Lemon4ksan/goose-wing/commit/90fc3a138e7ad5060436b3d9702800e5ee97f41f))
* **tls:** raise NewSessionTicket capacity to 1536 bytes for OpenSSL 3 mTLS tickets ([51dd741](https://github.com/Lemon4ksan/goose-wing/commit/51dd7414c4d95e260e326ffe248e13b451c90c32))
* **tls:** release RSA key slots after CertificateVerify and scrub popped QUIC secrets ([5de332c](https://github.com/Lemon4ksan/goose-wing/commit/5de332ce03aaeffc8b2926bad035864bd007e77a))
* **tls:** resolve quic 0x14 block, x509 signature verification, cert compression, and pq wire ordering ([04feaca](https://github.com/Lemon4ksan/goose-wing/commit/04feaca514dceb472c8207f9596cf9f37fd717a3))
* **tls:** restore 64KiB cert buffers, fail oversized hs msgs, enforce cumulative timeout, widen ALPN ([1d5059b](https://github.com/Lemon4ksan/goose-wing/commit/1d5059b079ecfc3005ae9a75e1818909da282cd3))
* **tls:** stream unlimited X.509 SANs, enforce ICA EKU, fix CVE-2025-61727 and RFC 5280 constraints ([102527f](https://github.com/Lemon4ksan/goose-wing/commit/102527f602aeaf02b28d66328ecc0d5b8f96a932))
* **tls:** wipe QUIC secrets on fail, emit TCP 0x0039 alert, handle QUIC NewSessionTicket ([0e6a84b](https://github.com/Lemon4ksan/goose-wing/commit/0e6a84b2142eecb585cbd48c8826b09a16e01a54))
* **toolchain:** allow multiple definition in gcc_stack.bat for dual link-cc.rsp ([f4ba16c](https://github.com/Lemon4ksan/goose-wing/commit/f4ba16c5512094242315f024a3354c7af0359811))
* **tools:** handle -is-handshaker-supported in BoGo shim for upstream BoringSSL runner ([b97707c](https://github.com/Lemon4ksan/goose-wing/commit/b97707ce345ea35691f52cbf8d2fe4f19d9f152f))
* **tools:** read C2SP x509-limbo expected_peer_name field in runner.py ([14c6e33](https://github.com/Lemon4ksan/goose-wing/commit/14c6e3393e00e1c87b601915f722fef8958bc2c8))
* **tools:** support upstream http2jp/hpack-test-case and qpackers/qifs schemas in runner.py ([08297bd](https://github.com/Lemon4ksan/goose-wing/commit/08297bdafaa335308a7d7222d7ed3c4792bece16))
* **tools:** support Wycheproof v1 publicKey schema and gzipped C2SP/CCTV ML-KEM-768 corpus ([d2a5115](https://github.com/Lemon4ksan/goose-wing/commit/d2a511550ed764b49fe918062e329e8ac578195f))
* **tools:** use []string ErrorMap in bogo_config.json and wire CRL checks in x509-limbo runner ([77c664d](https://github.com/Lemon4ksan/goose-wing/commit/77c664d75714b71c661180033465e2a34000f7f4))
* **tools:** use core:: builder operations in tls interop server ([a636457](https://github.com/Lemon4ksan/goose-wing/commit/a63645723960aa951f449fa95d92e14b30a1b504))
* **toxiproxy:** prevent RemoveToxic 503 timeout race on closing links ([3576ae2](https://github.com/Lemon4ksan/goose-wing/commit/3576ae2d000304869216e6f998b6bdae52d611b9))
* **url:** guard path manipulation and file url operations against buffer capacity abort ([1c9f318](https://github.com/Lemon4ksan/goose-wing/commit/1c9f318658a5eca615ec1ee0f8cd55f354ea5ea3))
* **url:** guard relative url resolution against fixed buffer capacity abort ([6869856](https://github.com/Lemon4ksan/goose-wing/commit/6869856a5f4746b4e11d6cf6695c83aec6e1f862))
* **url:** isolate query parameters at fragment delimiter and prevent key/truncation anomalies ([7c481da](https://github.com/Lemon4ksan/goose-wing/commit/7c481daed8dad15e9be118c02552b66d847045d5))
* **wing,core,http,net,server,client:** resolve pre-release findings and add RFC 7578 MultipartWriter ([bdcf26f](https://github.com/Lemon4ksan/goose-wing/commit/bdcf26fb99e6fded1183b43e62715e2c64894e34))
* wire cross-module H2/H3, pipeline, TLS SNI/SAN, and live server seams ([2341de7](https://github.com/Lemon4ksan/goose-wing/commit/2341de78c9f7c79eac575bf2ea42959f43f66dbd))
* **wire:** cast RFC status codes to u16 in service ShortCircuit ([25ae5a2](https://github.com/Lemon4ksan/goose-wing/commit/25ae5a24febf27a18d057a51430ff24a99ea3794))
* **wire:** enforce RFC 9113 stream and window invariants, eliminate HPACK integer wrap, and transactionalize cursor ([9f0ca32](https://github.com/Lemon4ksan/goose-wing/commit/9f0ca32ac13b6f7ca158d9b015e763c047dca886))
* **x509,crl:** enforce v2 cRLNumber, AIA syntax, root AKI/BC/EKU, and EE serial/SAN/EKU (x509-limbo 9760/9783) ([af25862](https://github.com/Lemon4ksan/goose-wing/commit/af2586235dc63efa090ce87708c8e31f871d7fe8))


### Performance Improvements

* apply Tier 1 zero-copy and primitive optimizations ([999ed3b](https://github.com/Lemon4ksan/goose-wing/commit/999ed3b8afef7ba3af4322f966658cc2c610a000))
* apply zero-allocation and SIMD/SWAR optimizations from audit swarm ([15f7987](https://github.com/Lemon4ksan/goose-wing/commit/15f7987006555f4470cf743d5ba74913ee7d8f79))
* **auth:** optimize allocations, complexity gates, and document public API ([60ad30d](https://github.com/Lemon4ksan/goose-wing/commit/60ad30d368232babfc6417e794eefe5caeaed8b5))
* **bench:** expand backpressure buffer to 16KB and add bounded batch drain loop ([6466099](https://github.com/Lemon4ksan/goose-wing/commit/6466099865a7cca305451ae47046e456178b267c))
* **bench:** expand backpressure pool to 64 slots and isolate ingress loop from stalled sockets ([5592acd](https://github.com/Lemon4ksan/goose-wing/commit/5592acd7fc254c3a2e34a56da143e0571f32588c))
* **bench:** flatten reactor ingress loop and unroll 4x AVX2 pipelined response batching ([d7e9e05](https://github.com/Lemon4ksan/goose-wing/commit/d7e9e05ae76a766c9676047dd80b027f7ae10db2))
* **bench:** implement 16-attempt tiered write fast path with EPOLL_WRITE flow control ([96aec0f](https://github.com/Lemon4ksan/goose-wing/commit/96aec0f1c24b479bd61cb35e169aa6467f25f3ca))
* **bench:** implement capacity-guarded multi-turn ingress loop in server reactor ([26c379b](https://github.com/Lemon4ksan/goose-wing/commit/26c379b7ec26a64b1b0b9f8ed8b9757bd8d9c795))
* **bench:** integrate O(1) slot stack, non-blocking backpressure, and fenced buffers ([c86afb9](https://github.com/Lemon4ksan/goose-wing/commit/c86afb9e2688f59e13c2e0b7bb42569901f46ac6))
* **bench:** optimize pipelined burst consumption via tight unrolled batch loop ([ab3fd21](https://github.com/Lemon4ksan/goose-wing/commit/ab3fd21e09dc7b0b488a74693623815611cd1dba))
* **client:** add zero-allocation reset_request and reset_response ([3d1ff15](https://github.com/Lemon4ksan/goose-wing/commit/3d1ff1515e6511cfb65f0a75cc06a25d5201ae42))
* **compress,server,net:** eliminate codec deficits, enable RIO TLS+H2, and refactor 5 package namespaces ([29ab21f](https://github.com/Lemon4ksan/goose-wing/commit/29ab21f4e7ebee1a428dbecd7021aa8bd07d7df0))
* **cookie:** hoist json reader scratch buffer, add compile-time max-age constant, and document public API ([82ef423](https://github.com/Lemon4ksan/goose-wing/commit/82ef4238097486f160ce4812a63ad2754dd3a3da))
* **core:** implement SIMD packed-pair search, Two-Way, and byteset table ([fb7d8b8](https://github.com/Lemon4ksan/goose-wing/commit/fb7d8b82cda832a808f41f905ae15a8c9a56df9a))
* **crypto,url,hpack:** pipeline AES-GCM seal, add ChaCha20-Poly1305 SIMD AEAD, and trim hot-path copies ([9f2beae](https://github.com/Lemon4ksan/goose-wing/commit/9f2beaef715750a63e4171182f5bbedf28fbf06c))
* **crypto:** add 4-block SSSE3 ChaCha20 and 2-way r^2 Poly1305 kernels (2.2x 1KB AEAD speedup) ([8c391cc](https://github.com/Lemon4ksan/goose-wing/commit/8c391cc42feea4b5cff8909d134a4c11eb42a163))
* eliminate redundant quickack syscall, wire SIMD CRLF scanner, and compact connection slots ([3fa8b28](https://github.com/Lemon4ksan/goose-wing/commit/3fa8b286a171c143c4716d0b3eb696a36c642f23))
* **hpack,url,crypto:** zero-alloc hot paths for HPACK, URL, and AES-GCM ([f6842c2](https://github.com/Lemon4ksan/goose-wing/commit/f6842c2c61ed3d52feb5bcb3b6a4b0c47687938e))
* **http,http2:** O(1) HPACK eviction & hash-slot caching, O(1) HeaderMap flags/hash LUTs, and single-pass H1 header parsing ([400e70e](https://github.com/Lemon4ksan/goose-wing/commit/400e70e32623a791d309faa494a2c2e3429d027a))
* **http3:** compact QPACK dynamic table arena in-place without 16KB stack scratch copy ([13cf772](https://github.com/Lemon4ksan/goose-wing/commit/13cf7728ae59dd97a95da5a67a3166156b7f41d4))
* **http:** eliminate allocations in digest fields and signatures, document public APIs ([ee33d09](https://github.com/Lemon4ksan/goose-wing/commit/ee33d0900ef8bf654c7a9dffbf6fe50e85a75b8b))
* **http:** implement single-pass SWAR header delimiter and character scanner ([3a45fa1](https://github.com/Lemon4ksan/goose-wing/commit/3a45fa14899a75c0d017e1f38a25857ba171dd28))
* implement zero-copy transport, framing, crypto fusion, and protocol engine optimizations ([398f59f](https://github.com/Lemon4ksan/goose-wing/commit/398f59f8b7218f5075539f34df6e483b121fa671))
* **json:** add bounded JSON string primitives and eliminate u8[&gt;..] scratch buffers ([e60baa1](https://github.com/Lemon4ksan/goose-wing/commit/e60baa1beea14d7c9b6cf8be0484704ebf2e0272))
* **net,server,tls:** replace eager static tables with lazy pools, enable L1 gzip SIMD, and add goose-io adapter ([7a8b9b4](https://github.com/Lemon4ksan/goose-wing/commit/7a8b9b43015ffaae110c5c47a365a67a1b2bb451))
* **server:** accelerate L7 pipeline stages and centralize RFC header constants ([fbb717c](https://github.com/Lemon4ksan/goose-wing/commit/fbb717c55eec61dc9696fc2e182a47b179e87b82))
* **server:** eliminate per-turn stack zero-init and accelerate L7 ([c2312e3](https://github.com/Lemon4ksan/goose-wing/commit/c2312e37a02fc81540ed414694aa2a654fd24f90))
* **server:** fast-path response serialization and zero-copy iov buffer ([d702406](https://github.com/Lemon4ksan/goose-wing/commit/d702406179e99dc8d9d077cc1c85470bbadd8cd9))
* **server:** hoist reactor tick clocks and expand active slots to 256 ([1ea70bc](https://github.com/Lemon4ksan/goose-wing/commit/1ea70bc4e7aba3f1253989484f7a7946bf052aad))
* **server:** hoist Request and Response out of pipelined ingress loop ([47b2fe8](https://github.com/Lemon4ksan/goose-wing/commit/47b2fe81ee47bf32f8220187638647bf6edbaa0d))
* **server:** integrate soa connection table and spsc ring into reactor ([dd850a1](https://github.com/Lemon4ksan/goose-wing/commit/dd850a1231276decade57a95693d0e77d4f94e1e))
* **server:** optimize core serve_reactor with FreeSlotStack and capacity-guarded ingress loop ([86f3cb4](https://github.com/Lemon4ksan/goose-wing/commit/86f3cb40674c4eea9297d3365f8b4d79efedba56))
* **server:** optimize zero-copy ingress, request/response resets, and pipelined route cache ([1955b67](https://github.com/Lemon4ksan/goose-wing/commit/1955b673cdf5ae48a90bb129f19e8cb05a5e6411))
* **server:** propagate direct wants_close flag eliminating cork_wire string scan ([0d146b8](https://github.com/Lemon4ksan/goose-wing/commit/0d146b8f44f547b2c0f5034a9a45a285f6241afe))
* **server:** single-pass swar request line parser ([95102ae](https://github.com/Lemon4ksan/goose-wing/commit/95102aec5f664aebd3f84ec3a62a1e96c51aa93d))
* **server:** zero-copy header spans, fast route matching, and vectorized response serialization ([5097e6e](https://github.com/Lemon4ksan/goose-wing/commit/5097e6e8ec7c2d30ee45df89e68a804077d98eec))
* **server:** zero-struct fast path loop, fixed date cache, 1024 epoll batching and socket buffer auto-tuning ([fae1529](https://github.com/Lemon4ksan/goose-wing/commit/fae15294845ee66d2c06b7f85356e879867ae149))
* **test-runner:** parallelize checks, add --fast/--opt/--debug and multi-pattern -p ([6aa26a0](https://github.com/Lemon4ksan/goose-wing/commit/6aa26a07b4d126bbf439b7a47b83c8041a93596e))
* **wing,core:** eliminate large-struct copies, byte loops, dynamic hot allocs, dead TLS helpers, and LIT warnings ([3c5591a](https://github.com/Lemon4ksan/goose-wing/commit/3c5591a0ca9b96130e075474607e8def1cd53ed5))


### Code Refactoring

* modernize all 19 modules with UFCS, errdefer rollback, and zero dead code ([9db9b7a](https://github.com/Lemon4ksan/goose-wing/commit/9db9b7a5f1a71b0f88ffd53662c74f284245bad8))
* **protocol:** encapsulate wire codecs, framers, and connection FSMs into namespace internal ([fa6083d](https://github.com/Lemon4ksan/goose-wing/commit/fa6083d703aecce8b99d30f239d7d3cfe57af527))
* **server,fingerprint:** make header memoization opt-in, expand ([20553be](https://github.com/Lemon4ksan/goose-wing/commit/20553befc4293c19c5dc49378be0675fac98012a))
* **test:** migrate test framework to goose-lit and move baseline to .lit/ ([2396727](https://github.com/Lemon4ksan/goose-wing/commit/23967270774c8d32fb0fc28296ac19340fd49a68))
* **wing:** split Wave 3 packages (http, net, tls, client, server) into public and internal namespaces ([e20a3e1](https://github.com/Lemon4ksan/goose-wing/commit/e20a3e1887ca7bbbeb15c191f4dd15812261aff3))


### Build System

* **release:** fix cross-platform .build sidecars, upgrade CI to Goose v2026.4, and prepare v0.1.0 ([61a1a74](https://github.com/Lemon4ksan/goose-wing/commit/61a1a74374cdb4c77d1ad1283e0c4d9966596840))
